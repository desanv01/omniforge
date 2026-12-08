"""Owned fake SQL ports and migration shape only; no DB/account/session runtime."""
from contextlib import contextmanager
import copy
from dataclasses import replace
import importlib.util
import ast
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import UUID

from sqlalchemy.exc import SQLAlchemyError

from services.api.identity import owner_binding_repository as repo
from services.api.identity.contracts import OwnerIdentityPolicy, OwnerBindingSnapshot


class Result:
    def __init__(self, engine, value=None):
        self.engine, self.value = engine, value
    def mappings(self):
        return self
    def one_or_none(self):
        return copy.deepcopy(self.value)
    def scalar_one_or_none(self):
        return self.value
    def close(self):
        self.engine.results_closed += 1


class NativeConnection:
    closed = broken = False
    def __init__(self, autocommit=False):
        self.autocommit = autocommit


class Connection:
    closed = invalidated = False
    def __init__(self, engine, transaction):
        self.engine, self.transaction = engine, transaction
        self.closed = self.invalidated = False
        self.dialect = engine.dialect
        native = NativeConnection(engine.autocommit)
        if engine.unsupported_native:
            native = object()
        self.connection = SimpleNamespace(driver_connection=native,
            dbapi_connection=object() if engine.ambiguous_native else native)
    def get_execution_options(self):
        return self.engine.connection_options
    def get_isolation_level(self):
        if self.engine.invalidate_probe:
            self.invalidated = True
        if self.engine.swap_probe:
            native = NativeConnection()
            self.connection = SimpleNamespace(driver_connection=native, dbapi_connection=native)
        return self.engine.isolation
    def in_transaction(self):
        return self.transaction
    def execute(self, statement, params):
        sql = str(statement)
        self.engine.calls.append((sql, copy.deepcopy(params)))
        self.transaction = True
        if sql == repo._LOCK:
            return Result(self.engine)
        if sql == repo._PRINCIPAL:
            return Result(self.engine, params['owner'] if self.engine.principal_exists else None)
        if sql.startswith(repo._SELECT):
            return Result(self.engine, self.engine.row if self.engine.principal_exists else None)
        if sql == repo._INSERT:
            self.engine.row = dict(owner_principal_id=params['owner'], issuer=params['issuer'], subject=params['subject'],
                revision=1, epoch=0, state='active', enabled=False)
        elif sql == repo._UPDATE:
            row = self.engine.row
            if not row or (row['revision'], row['epoch'], row['issuer'], row['subject']) != (
                    params['old_revision'], params['old_epoch'], params['old_issuer'], params['old_subject']):
                return Result(self.engine)
            self.engine.row = {**row, 'issuer': params['issuer'], 'subject': params['subject'],
                'revision': row['revision'] + 1, 'epoch': row['epoch'] + 1,
                'state': params['state'], 'enabled': params['enabled']}
        else:
            raise AssertionError('Unexpected fixed SQL')
        self.engine.mutations += 1
        return Result(self.engine, self.engine.row)


class Engine:
    hide_parameters, echo = True, False
    def __init__(self):
        self.row, self.calls = None, []
        self.checkouts = self.mutations = self.results_closed = self.commits = 0
        self.principal_exists, self.invalidate_probe = True, False
        self.invalid_on_checkout = False
        self.isolation, self.fail_commit = 'READ COMMITTED', None
        self.dialect = repo.PGDialect_psycopg(dbapi=repo.psycopg)
        self.autocommit, self.ambiguous_native, self.unsupported_native = False, False, False
        self.swap_probe = False
        self.engine_options, self.connection_options = {}, {}
    def get_execution_options(self):
        return self.engine_options
    @contextmanager
    def connect(self):
        conn = Connection(self, False)
        conn.invalidated = self.invalid_on_checkout
        self.checkouts += 1
        try:
            yield conn
        finally:
            conn.closed = True
            self.checkouts -= 1
    @contextmanager
    def begin(self):
        prior = copy.deepcopy(self.row)
        conn = Connection(self, True)
        self.checkouts += 1
        try:
            try:
                yield conn
            except BaseException:
                self.row = prior
                raise
            self.commits += 1
            if self.fail_commit is not None:
                raise self.fail_commit  # Simulate a lost reply after actual commit.
        finally:
            conn.closed = True
            self.checkouts -= 1


class OwnerBindingRepositoryTests(unittest.TestCase):
    def setUp(self):
        # No driver instance is constructed; only the exact class admission symbol
        # is replaced within each fake-port test and restored by unittest.
        native_class = patch.object(repo.psycopg, 'Connection', NativeConnection)
        native_class.start()
        self.addCleanup(native_class.stop)
        self.engine = Engine()
        self.owner = UUID(int=11)
        self.issuer, self.subject = 'https://owner.invalid/exact', 'Opaque-subject'
        self.writer = repo.TrustedOwnerBindingWriter(self.engine, expected_owner_principal_id=self.owner)
        self.policy, self.binding = repo.bind_owner_reads(self.engine, expected_owner_principal_id=self.owner)
        self.addCleanup(lambda: self.assertEqual(self.engine.checkouts, 0))
    def initialize(self):
        return self.writer.initialize(issuer=self.issuer, subject=self.subject)

    def test_native_autocommit_unknown_unsupported_and_options_refuse_before_sql(self):
        cases = (
            ('autocommit', True), ('autocommit', None), ('autocommit', 0),
            ('ambiguous_native', True), ('unsupported_native', True),
            ('engine_options', {'isolation_level': 'AUTOCOMMIT'}),
            ('connection_options', {'isolation_level': 'AUTOCOMMIT'}),
            ('connection_options', {'isolation_level': None}),
            ('dialect', SimpleNamespace(dbapi=repo.psycopg)),
        )
        for attribute, value in cases:
            with self.subTest(attribute=attribute, value_type=type(value).__name__):
                engine = Engine()
                setattr(engine, attribute, value)
                writer = repo.TrustedOwnerBindingWriter(engine, expected_owner_principal_id=self.owner)
                with self.assertRaises(repo.OwnerBindingRepositoryError) as error:
                    writer.initialize(issuer=self.issuer, subject=self.subject)
                self.assertEqual(error.exception.code, 'state_unavailable')
                self.assertEqual(engine.isolation, 'READ COMMITTED')
                self.assertEqual(engine.calls, [])
                self.assertEqual((engine.checkouts, engine.mutations, engine.commits), (0, 0, 0))
                self.assertFalse(writer._uncertain)

    def test_isolation_probe_native_replacement_refuses_before_lock(self):
        self.engine.swap_probe = True
        with self.assertRaises(repo.OwnerBindingRepositoryError):
            self.initialize()
        self.assertEqual(self.engine.calls, [])
        self.assertEqual(self.engine.checkouts, 0)

    def test_initial_existing_principal_disabled_and_two_fresh_reads(self):
        first = self.initialize()
        self.assertEqual(first, OwnerBindingSnapshot(self.owner, self.issuer, self.subject, 1, 0, 'active'))
        self.assertEqual(self.policy.load_current(), OwnerIdentityPolicy(self.owner, self.issuer, 1, 0, False))
        self.assertEqual(self.binding.load_current(owner_principal_id=self.owner), first)
        updated = self.writer.compare_update(first, issuer=self.issuer, subject=self.subject, enabled=True)
        self.assertEqual(self.policy.load_current().expected_revision, 2)
        self.assertEqual(self.binding.load_current(owner_principal_id=self.owner), updated)
        self.assertEqual(self.engine.commits, 2)
        self.assertEqual(len(self.engine.calls), self.engine.results_closed)
        self.assertNotIn(self.subject, repr(first))
        self.assertNotIn(self.issuer, repr(self.writer))

    def test_absent_or_foreign_principal_never_bootstraps_or_discloses(self):
        self.engine.principal_exists = False
        with self.assertRaises(repo.OwnerBindingRepositoryError):
            self.initialize()
        self.assertEqual(self.engine.mutations, 0)
        self.engine.principal_exists = True
        self.initialize()
        self.engine.row['owner_principal_id'] = UUID(int=12)
        for read in (self.policy.load_current, lambda: self.binding.load_current(owner_principal_id=self.owner)):
            with self.assertRaises(repo.OwnerBindingRepositoryError):
                read()
        self.assertTrue(all('INSERT INTO principals' not in s and 'case_grants' not in s for s, _ in self.engine.calls))

    def test_exact_cas_rotation_and_terminal_monotonic_revocation(self):
        first = self.initialize()
        second = self.writer.compare_update(first, issuer='https://other.invalid/', subject='New-subject', enabled=True)
        self.assertEqual((second.revision, second.epoch), (2, 1))
        revoked = self.writer.revoke(second)
        self.assertEqual((revoked.revision, revoked.epoch, revoked.state), (3, 2, 'revoked'))
        self.assertFalse(self.policy.load_current().enabled)
        self.assertEqual(self.binding.load_current(owner_principal_id=self.owner).state, 'revoked')
        for expected in (first, second, revoked):
            with self.assertRaises(repo.OwnerBindingRepositoryError):
                self.writer.compare_update(expected, issuer=self.issuer, subject=self.subject, enabled=True)
        self.assertEqual(self.engine.mutations, 3)

    def test_stale_reinitialize_and_stale_issuer_subject_epoch_writes_refused(self):
        first = self.initialize()
        with self.assertRaises(repo.OwnerBindingRepositoryError) as caught:
            self.initialize()
        self.assertEqual(caught.exception.code, 'stale_write')
        for expected in (replace(first, epoch=1), replace(first, subject='other'), replace(first, issuer=self.issuer + '/'), replace(first, revision=2)):
            with self.assertRaises(repo.OwnerBindingRepositoryError) as caught:
                self.writer.revoke(expected)
            self.assertEqual(caught.exception.code, 'stale_write')
        self.assertEqual(self.engine.mutations, 1)

    def test_input_is_not_authority_and_invalid_exact_values_never_reach_sql(self):
        for method in (lambda: self.writer.compare_update(None, issuer=self.issuer, subject=self.subject, enabled=True),
                       lambda: self.writer.revoke({'verified': True}),
                       lambda: self.writer.initialize(issuer='http://bad.invalid', subject=self.subject),
                       lambda: self.binding.load_current(owner_principal_id=UUID(int=12))):
            with self.assertRaises(repo.OwnerBindingRepositoryError):
                method()
        self.assertEqual(self.engine.calls, [])

    def test_fresh_live_connections_and_read_committed_are_mandatory(self):
        self.initialize()
        self.engine.calls.clear()
        for change, value in (('invalid_on_checkout', True), ('invalidate_probe', True), ('isolation', 'REPEATABLE READ')):
            setattr(self.engine, change, value)
            with self.assertRaises(repo.OwnerBindingRepositoryError):
                self.policy.load_current()
            self.assertEqual(self.engine.calls, [])
            setattr(self.engine, change, False if change != 'isolation' else 'READ COMMITTED')

    def test_inconsistent_and_missing_rows_refuse_both_reads(self):
        self.initialize()
        baseline = copy.deepcopy(self.engine.row)
        for value in (None, {**baseline, 'revision': True}, {**baseline, 'epoch': -1},
                      {**baseline, 'issuer': self.issuer + '?secret'}, {**baseline, 'subject': 'x' * 256},
                      {**baseline, 'enabled': True, 'state': 'revoked'}):
            self.engine.row = value
            for read in (self.policy.load_current, lambda: self.binding.load_current(owner_principal_id=self.owner)):
                with self.assertRaises(repo.OwnerBindingRepositoryError):
                    read()

    def test_commit_uncertainty_latches_writer_without_retry_or_value_reflection(self):
        first = self.initialize()
        self.engine.fail_commit = SQLAlchemyError('PRIVATE_SENTINEL')
        with self.assertRaises(repo.OwnerBindingRepositoryError) as caught:
            self.writer.revoke(first)
        self.assertEqual(caught.exception.code, 'write_unconfirmed')
        self.assertNotIn('PRIVATE_SENTINEL', str(caught.exception))
        calls = len(self.engine.calls)
        with self.assertRaises(repo.OwnerBindingRepositoryError):
            self.writer.revoke(first)
        self.assertEqual(len(self.engine.calls), calls)
        self.engine.fail_commit = None
        self.assertEqual(self.binding.load_current(owner_principal_id=self.owner).state, 'revoked')

    def test_control_during_commit_latches_and_propagates_after_checkout_settlement(self):
        first = self.initialize()
        self.engine.fail_commit = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.writer.revoke(first)
        self.assertEqual(self.engine.checkouts, 0)
        with self.assertRaises(repo.OwnerBindingRepositoryError) as caught:
            self.writer.revoke(first)
        self.assertEqual(caught.exception.code, 'write_unconfirmed')

    def test_sql_shape_uses_existing_principal_locks_and_full_cas(self):
        first = self.initialize()
        self.writer.revoke(first)
        statements = [s for s, _ in self.engine.calls]
        self.assertEqual(statements[1], 'SELECT id FROM public.principals WHERE id=:owner')
        self.assertNotIn('FOR KEY SHARE', statements[1])
        self.assertTrue(any('FOR UPDATE OF s' in s for s in statements))
        for fragment in ('revision=:old_revision', 'epoch=:old_epoch', 'issuer=:old_issuer', 'subject=:old_subject', "state='active'"):
            self.assertIn(fragment, repo._UPDATE)
        self.assertIn('pg_catalog.pg_advisory_xact_lock', repo._LOCK)

    def test_migration_additive_chain_constraints_history_and_no_bootstrap(self):
        path = Path(__file__).resolve().parents[3] / 'migrations/versions/0010_owner_oidc_binding.py'
        spec = importlib.util.spec_from_file_location('owner_migration', path)
        migration = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(migration)
        self.assertEqual(migration.down_revision, '0009_provider_diagnostics')
        with patch.object(migration.op, 'execute') as execute:
            migration.upgrade()
        ddl = execute.call_args.args[0]
        for fragment in ('REFERENCES public.principals(id)', 'CHECK(singleton=1)', "OLD.state='revoked'", 'OLD.epoch+1',
                         'OLD.revision::bigint+1', 'BEFORE UPDATE OR DELETE', 'AFTER INSERT OR UPDATE', 'SET search_path=pg_catalog'):
            self.assertIn(fragment, ddl)
        self.assertNotIn('INSERT INTO principals', ddl)
        self.assertNotIn('case_grants', ddl)
        self.assertNotIn('token', ddl.lower())
        self.assertIn('LANGUAGE plpgsql SECURITY DEFINER', ddl)
        self.assertIn("TG_RELID<>'public.owner_oidc_state'::pg_catalog.regclass", ddl)
        self.assertIn('REVOKE ALL ON TABLE public.owner_oidc_state,public.owner_oidc_history FROM PUBLIC', ddl)
        self.assertIn('public.retain_owner_oidc_history() FROM PUBLIC', ddl)
        self.assertIn('a.grantee<>p.proowner', ddl)
        self.assertIn('a.grantee<>c.relowner', ddl)
        with self.assertRaises(RuntimeError):
            migration.downgrade()

    def test_postgres_fixture_inert_discovery_and_no_ambient_runtime(self):
        from tests.integration.core import owner_binding as fixture
        self.assertEqual(unittest.defaultTestLoader.loadTestsFromTestCase(
            fixture.OwnerBindingPostgresProof).countTestCases(), 1)
        self.assertIsNone(fixture.OwnerBindingPostgresProof.inputs)
        source = Path(fixture.__file__).read_text(encoding='utf-8')
        tree = ast.parse(source)
        calls = {node.func.attr for node in ast.walk(tree)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)}
        self.assertTrue({'create_engine', 'from_env', 'run_env', 'dispose'}.isdisjoint(calls))
        self.assertIn('versions[0] == HEAD and target == BASE', source)
        self.assertIn('repository._native(connection, engine)', source)

    def test_postgres_fixture_exact_trusted_server_pin_and_redacted_mismatches(self):
        from tests.integration.core import owner_binding as fixture
        inputs = fixture.Inputs(None, None, None, None, None, 'trusted-owner')
        self.assertEqual(inputs.server_address, '127.0.0.1')
        pin = fixture.server_address('172.19.0.2')
        row = ('fixture-db', 'fixture-role', 'fixture-role', pin, 5432, None, 160013, '5s', '1s', '5s')
        # All five real connection identities use the same explicit pin; neither
        # another RFC1918 address nor the SQL-observed value can expand it.
        for _ in range(5):
            self.assertTrue(all(fixture.identity_checks(row, 'fixture-db', 'fixture-role', pin).values()))
            flags = fixture.identity_checks(row, 'fixture-db', 'fixture-role', '127.0.0.1')
            self.assertEqual([key for key, value in flags.items() if not value], ['server_address_pin'])
            other = (*row[:3], '172.19.0.3', *row[4:])
            self.assertFalse(fixture.identity_checks(other, 'fixture-db', 'fixture-role', pin)['server_address_pin'])
            self.assertNotIn(pin, repr(flags))
        class Callback:
            def __eq__(self, other):
                raise AssertionError('Caller callback invoked')
            def __str__(self):
                raise AssertionError('Must not coerce caller object')
        for value in (None, Callback(), 'localhost', '172.019.0.2', '0.0.0.0', '224.0.0.1'):
            with self.subTest(kind=type(value).__name__), self.assertRaises((AssertionError, ValueError)):
                fixture.server_address(value)

    def test_postgres_fixture_projects_address_without_netmask_and_refuses_null(self):
        from tests.integration.core import owner_binding as fixture
        source = Path(fixture.__file__).read_text(encoding='utf-8')
        tree = ast.parse(source)
        qualify = next(node for node in ast.walk(tree)
                       if isinstance(node, ast.FunctionDef) and node.name == 'qualify')
        sql = [node.value for node in ast.walk(qualify)
               if isinstance(node, ast.Constant) and type(node.value) is str
               and 'inet_server_addr' in node.value]
        self.assertEqual(len(sql), 1)
        self.assertIn('pg_catalog.host(pg_catalog.inet_server_addr())', sql[0])
        self.assertNotIn('inet_server_addr()::text', sql[0])
        null_row = ('fixture-db', 'fixture-role', 'fixture-role', None, 5432, None, 160013, '5s', '1s', '5s')
        with self.assertRaises(AssertionError):
            fixture.identity_checks(null_row, 'fixture-db', 'fixture-role', '172.19.0.2')
        # Raw inet-to-text display must not be accepted or normalized by Python;
        # SQL's host() projection is the single representation correction.
        mask_row = (*null_row[:3], '172.19.0.2/32', *null_row[4:])
        flags = fixture.identity_checks(mask_row, 'fixture-db', 'fixture-role', '172.19.0.2')
        self.assertEqual([name for name, passed in flags.items() if not passed], ['server_address_pin'])

    def test_postgres_fixture_settles_both_operations_without_formatting(self):
        from tests.integration.core import owner_binding as fixture
        class PrivateError(Exception):
            def __str__(self):
                raise AssertionError('Must never format cleanup errors')
        calls, failures = [], []
        cancellation = KeyboardInterrupt()
        class Broken:
            def rollback(self):
                calls.append('rollback')
                raise PrivateError()
            def close(self):
                calls.append('close')
                raise cancellation
        self.assertIs(fixture.settle(Broken(), failures), cancellation)
        self.assertEqual(calls, ['rollback', 'close'])
        self.assertEqual(failures, calls)

    def test_postgres_fixture_preserves_checkout_evidence_and_pool_failure(self):
        from tests.integration.core import owner_binding as fixture
        engines = tuple(SimpleNamespace(pool=SimpleNamespace(checkedout=lambda: 0)) for _ in range(5))
        inputs = fixture.Inputs(*engines, owner_role='fixture-migration-owner')
        proof = fixture.Proof(inputs)
        def swallowed_pool_failure():
            engines[0].pool.logger.error(object())  # Sink must not format arguments.
        with patch.object(proof, 'qualify', swallowed_pool_failure), patch.object(proof, 'exercise'):
            receipt = proof.run()
        self.assertEqual(receipt['status'], 'failed')
        self.assertEqual(receipt['initial_checkouts'], [0] * 5)
        self.assertEqual(receipt['final_checkouts'], [0] * 5)
        self.assertIn('pool_lifecycle_log', receipt['cleanup_failures'])
        self.assertTrue(receipt['loggers_restored'])
        self.assertTrue(all('logger' not in vars(e) and 'logger' not in vars(e.pool) for e in engines))
        cancellation = KeyboardInterrupt()
        proof = fixture.Proof(inputs)
        with patch.object(proof, 'qualify', side_effect=cancellation):
            with self.assertRaises(KeyboardInterrupt):
                proof.run()
        self.assertEqual(proof.receipt['status'], 'cancelled')
        self.assertEqual(proof.receipt['final_checkouts'], [0] * 5)
        self.assertTrue(proof.receipt['loggers_restored'])


if __name__ == '__main__':
    unittest.main()

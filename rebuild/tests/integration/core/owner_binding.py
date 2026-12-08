"""OPT-IN disposable PG16 proof; inert until Main injects five guarded engines.

No environment/config, engine construction, role/database creation or disposal.
Main must qualify the CI service/socket/cluster and exclusively own two fresh
fixture databases and three unprivileged fixture roles before releasing this.
The normal API, historical 0009 runner and installed migration default are unused.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
from ipaddress import IPv4Address
from pathlib import Path
import unittest
from uuid import uuid4

from alembic.config import Config
from alembic.runtime.environment import EnvironmentContext
from alembic.script import ScriptDirectory
from sqlalchemy import event, inspect, text
from sqlalchemy.exc import DBAPIError

from infra.core.doctor import _OwnedLifecycleLog
from services.api.identity import owner_binding_repository as repository
from tests.integration.core.provider_diagnostics_runner import projections


BASE = '0009_provider_diagnostics'
HEAD = '0010_owner_oidc_binding'
UPGRADE_DB = 'omniforge_owner_binding_0010_ci_upgrade'
FRESH_DB = 'omniforge_owner_binding_0010_ci_fresh'
WRITER = 'of_owner_binding_writer_ci'
READER = 'of_owner_binding_reader_ci'
OUTSIDER = 'of_owner_binding_public_ci'
FUNCTIONS = ('guard_owner_oidc_state', 'record_owner_oidc_state', 'retain_owner_oidc_history')


def require(value):
    if not value:
        raise AssertionError('Owner binding disposable proof refused')


@dataclass(frozen=True, repr=False)
class Inputs:
    owner: object
    writer: object
    reader: object
    outsider: object
    fresh_owner: object
    owner_role: str
    server_address: str = '127.0.0.1'  # Trusted assembly pin, not a SQL observation.


def server_address(value):
    require(type(value) is str and len(value) <= 15)
    parsed = IPv4Address(value)
    require(str(parsed) == value and not parsed.is_unspecified and not parsed.is_multicast
            and value != '255.255.255.255')
    return value


def identity_checks(row, database, role, address):
    # Safe fixed mismatch categories, never values. SQLAlchemy's trusted Row is
    # detached to primitive scalars before comparisons; no arbitrary callbacks.
    from sqlalchemy.engine import Row
    require(type(row) in (tuple, Row) and len(row) == 10)
    cells = tuple(row)
    require(type(database) is str and type(role) is str and type(address) is str
        and all(type(cells[index]) is str for index in (0, 1, 2, 3, 7, 8, 9))
        and type(cells[4]) is int and type(cells[6]) is int)
    return dict(database_and_roles=cells[:3] == (database, role, role),
        server_address_pin=cells[3] == address,
        positive_server_port=cells[4] > 0,
        postgres_major_16=160000 <= cells[6] < 170000,
        exact_timeouts=cells[7:] == ('5s', '1s', '5s'))


def settle(connection, failures):
    """Try both operations independently; never format an underlying failure."""
    control = None
    for name in ('rollback', 'close'):
        try:
            getattr(connection, name)()
        except BaseException as error:
            failures.append(name)
            if isinstance(error, (KeyboardInterrupt, SystemExit)):
                control = control or error
    return control


class Proof:
    def __init__(self, inputs):
        self.inputs = inputs
        self.failures = []
        self.retained_baseline = None
        self.receipt = dict(status='not_started', checks=[], initial_checkouts=[],
                            final_checkouts=[], cleanup_failures=[], loggers_restored=False,
                            original20_preserved=None)

    @contextmanager
    def connection(self, engine):
        connection = engine.connect()
        error = None
        try:
            yield connection
        except BaseException as caught:
            error = caught
            raise
        finally:
            control = settle(connection, self.failures)
            if control is not None and not isinstance(error, (KeyboardInterrupt, SystemExit)):
                raise control

    def execute(self, engine, sql, params=None):
        with self.connection(engine) as connection:
            return connection.execute(text(sql), params or {}).scalar_one()

    def mark(self, stage):
        # Only internal constant call sites supply these labels.
        self.receipt['checks'].append(stage)

    def migrate(self, engine, target):
        require(target in (BASE, HEAD))
        config = Config()  # No ini/env/config discovery.
        config.set_main_option('script_location', str(Path(__file__).resolve().parents[3] / 'migrations'))
        scripts = ScriptDirectory.from_config(config)
        with self.connection(engine) as connection:
            if inspect(connection).has_table('alembic_version', schema='public'):
                versions = connection.execute(text('SELECT version_num FROM public.alembic_version')).scalars().all()
                require(len(versions) == 1 and versions[0] in (BASE, HEAD))
                require(not (versions[0] == HEAD and target == BASE))
            connection.execute(text('SET LOCAL search_path=public,pg_catalog'))
            # Same revision-step calculation used by pinned Alembic command.upgrade;
            # do not run migrations/env.py (it discovers settings/creates an engine).
            with EnvironmentContext(config, scripts,
                    fn=lambda revision, context: scripts._upgrade_revs(target, revision),
                    destination_rev=target) as context:
                context.configure(connection=connection, version_table_schema='public')
                context.run_migrations()
            connection.commit()
        require(self.execute(engine, 'SELECT version_num FROM public.alembic_version') == target)

    def qualify(self):
        i = self.inputs
        self.receipt['qualification'] = 'input_context'
        require(type(i) is Inputs and type(i.owner_role) is str
                and i.owner_role not in (WRITER, READER, OUTSIDER))
        address = server_address(i.server_address)
        expected = ((i.owner, UPGRADE_DB, i.owner_role), (i.writer, UPGRADE_DB, WRITER),
                    (i.reader, UPGRADE_DB, READER), (i.outsider, UPGRADE_DB, OUTSIDER),
                    (i.fresh_owner, FRESH_DB, i.owner_role))
        identities = []
        for engine, database, role in expected:
            self.receipt['qualification'] = 'engine_context'
            require(engine.hide_parameters is True and engine.echo in (False, None))
            with self.connection(engine) as connection:
                # Also verifies actual native non-autocommit before fixture SQL.
                self.receipt['qualification'] = 'native_admission'
                repository._native(connection, engine)
                self.receipt['qualification'] = 'identity_query'
                row = connection.execute(text("""SELECT current_database(),current_user,session_user,
                    pg_catalog.host(pg_catalog.inet_server_addr()),inet_server_port(),pg_postmaster_start_time(),
                    current_setting('server_version_num')::integer,
                    current_setting('statement_timeout'),current_setting('lock_timeout'),
                    current_setting('idle_in_transaction_session_timeout')""")).one()
                self.receipt['qualification'] = 'identity_predicate'
                checks = identity_checks(row, database, role, address)
                self.receipt['qualification_refusals'] = [name for name, passed in checks.items() if not passed]
                require(all(checks.values()))
                identities.append(tuple(row[3:6]))
                if role in (WRITER, READER, OUTSIDER):
                    self.receipt['qualification'] = 'role_flags'
                    flags = connection.execute(text("""SELECT rolsuper,rolcreaterole,rolcreatedb,
                        rolreplication,rolbypassrls,EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members
                        WHERE member=r.oid) FROM pg_catalog.pg_roles r WHERE rolname=current_user""")).one()
                    require(tuple(flags) == (False,) * 6)
        self.receipt['qualification'] = 'same_socket_metadata'
        require(len(set(identities)) == 1)
        self.receipt['qualification'] = 'native_autobegin'
        with self.connection(i.writer) as connection:
            native = repository._native(connection, i.writer)[1]
            require(connection.in_transaction() is False and native.autocommit is False)
            require(connection.execute(text('SELECT 1')).scalar_one() == 1
                    and connection.in_transaction() is True
                    and native.info.transaction_status is repository.psycopg.pq.TransactionStatus.INTRANS)
        # Independent cross-engine cluster correlation, not only socket metadata.
        self.receipt['qualification'] = 'same_database_advisory'
        with self.connection(i.owner) as holder:
            holder.execute(text('SELECT pg_catalog.pg_advisory_xact_lock(:key)'), {'key': repository._LOCK_KEY})
            for engine in (i.writer, i.reader, i.outsider):
                require(self.execute(engine, 'SELECT pg_catalog.pg_try_advisory_xact_lock(:key)',
                                     {'key': repository._LOCK_KEY}) is False)
            # Advisory locks are database scoped. Correlate the other database
            # through this exact live owner session and a fresh transaction-local
            # marker, rather than pretending an advisory key crosses databases.
            self.receipt['qualification'] = 'fresh_database_marker'
            marker = 'of-owner-binding-' + uuid4().hex
            holder.execute(text("SELECT pg_catalog.set_config('application_name',:marker,true)"), {'marker': marker})
            pid, started = holder.execute(text("SELECT pid,backend_start FROM pg_catalog.pg_stat_activity WHERE pid=pg_catalog.pg_backend_pid()")).one()
            require(self.execute(i.fresh_owner, """SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity
                WHERE pid=:pid AND backend_start=:started AND application_name=:marker
                AND datname=:database AND usename=current_user)""",
                {'pid': pid, 'started': started, 'marker': marker, 'database': UPGRADE_DB}) is True)
        self.receipt['qualification'] = 'empty_databases'
        for engine in (i.owner, i.fresh_owner):
            require(self.execute(engine, """SELECT count(*) FROM pg_catalog.pg_class c
                JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
                WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','S','f')""") == 0)
        self.mark('pg16_native_bounded_same_cluster_two_empty_databases')
        self.receipt['qualification'] = 'complete'

    def catalogue(self, engine):
        with self.connection(engine) as connection:
            rows = connection.execute(text("""SELECT p.proname,p.prosecdef,p.proconfig,
                pg_catalog.pg_get_userbyid(p.proowner),
                EXISTS(SELECT 1 FROM pg_catalog.aclexplode(COALESCE(p.proacl,
                    pg_catalog.acldefault('f',p.proowner))) a WHERE a.grantee<>p.proowner)
                FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
                WHERE n.nspname='public' AND p.proname IN
                  ('guard_owner_oidc_state','record_owner_oidc_state','retain_owner_oidc_history')
                ORDER BY p.proname""")).all()
            require(len(rows) == 3)
            for name, definer, config, owner, external in rows:
                require(name in FUNCTIONS and definer is (name == 'record_owner_oidc_state')
                        and config == ['search_path=pg_catalog']
                        and owner == self.inputs.owner_role and external is False)
            owners = connection.execute(text("""SELECT pg_catalog.pg_get_userbyid(relowner)
                FROM pg_catalog.pg_class WHERE oid IN ('public.owner_oidc_state'::regclass,
                    'public.owner_oidc_history'::regclass)""")).scalars().all()
            require(owners == [self.inputs.owner_role] * 2)
            fks = connection.execute(text("""SELECT condeferrable,condeferred,confdeltype
                FROM pg_catalog.pg_constraint WHERE contype='f' AND conrelid IN
                ('public.owner_oidc_state'::regclass,'public.owner_oidc_history'::regclass)""")).all()
            require(len(fks) == 2 and all(tuple(row) == (False, False, 'a') for row in fks))

    def denied(self, engine, sql, params=None, code='42501'):
        try:
            with self.connection(engine) as connection:
                connection.execute(text(sql), params or {})
        except DBAPIError as error:
            require(getattr(error.orig, 'sqlstate', None) == code)
        else:
            require(False)

    def state(self):
        with self.connection(self.inputs.owner) as connection:
            state = connection.execute(text('SELECT revision,epoch,state,enabled,subject,issuer FROM public.owner_oidc_state')).all()
            history = connection.execute(text('SELECT revision,epoch,state,enabled,subject,issuer FROM public.owner_oidc_history ORDER BY revision')).all()
            return tuple(tuple(row) for row in state), tuple(tuple(row) for row in history)

    def baseline(self, connection):
        result = projections(connection)  # Existing eighteen-table resource proof.
        for table in ('provider_diagnostics', 'provider_diagnostic_rounds'):
            # Fixed internal identifiers only; include the two 0009 tables too.
            rows = connection.execute(text('SELECT md5(row_to_json(t)::text) FROM public.' + table + ' t ORDER BY 1')).scalars().all()
            columns = connection.execute(text("""SELECT column_name,data_type,is_nullable,column_default
                FROM information_schema.columns WHERE table_schema='public' AND table_name=:table
                ORDER BY ordinal_position"""), {'table': table}).all()
            constraints = connection.execute(text("""SELECT conname,pg_catalog.pg_get_constraintdef(oid)
                FROM pg_catalog.pg_constraint WHERE conrelid=CAST(:table AS pg_catalog.regclass)
                ORDER BY conname"""), {'table': 'public.' + table}).all()
            indexes = connection.execute(text("""SELECT indexname,indexdef FROM pg_catalog.pg_indexes
                WHERE schemaname='public' AND tablename=:table ORDER BY indexname"""), {'table': table}).all()
            require(columns and constraints)
            result[table] = (tuple(rows), tuple(tuple(row) for row in columns),
                             tuple(tuple(row) for row in constraints), tuple(tuple(row) for row in indexes))
        return result

    def exercise(self):
        i = self.inputs
        self.receipt['stage'] = 'migration_upgrade'
        self.migrate(i.owner, BASE)
        principal, missing = uuid4(), uuid4()
        with self.connection(i.owner) as connection:
            connection.execute(text("INSERT INTO public.principals(id,label,token_hash) VALUES(:p,'synthetic owner binding',:h)"),
                               {'p': principal, 'h': hashlib.sha256(principal.bytes).hexdigest()})
            connection.commit()
            baseline = self.baseline(connection)
            self.retained_baseline = baseline
        self.migrate(i.owner, HEAD)
        self.catalogue(i.owner)
        with self.connection(i.owner) as connection:
            require(self.baseline(connection) == baseline)
        self.migrate(i.owner, HEAD)
        require(self.state() == ((), ()))
        self.mark('0009_to_0010_original18_preserved_idempotent')
        self.receipt['stage'] = 'migration_fresh'
        self.migrate(i.fresh_owner, HEAD)
        self.catalogue(i.fresh_owner)
        self.migrate(i.fresh_owner, HEAD)
        require(self.execute(i.fresh_owner, 'SELECT count(*) FROM public.owner_oidc_history') == 0)
        self.mark('fresh_0010_idempotent')
        self.receipt['stage'] = 'role_grants_and_initialization'
        # Closed fixture-role identifiers only; supplied engines do not select SQL.
        with self.connection(i.owner) as connection:
            connection.execute(text('REVOKE CREATE ON SCHEMA public FROM PUBLIC'))
            connection.execute(text('GRANT USAGE ON SCHEMA public TO of_owner_binding_writer_ci,of_owner_binding_reader_ci,of_owner_binding_public_ci'))
            connection.execute(text('GRANT SELECT(id) ON public.principals TO of_owner_binding_writer_ci,of_owner_binding_reader_ci'))
            connection.execute(text('GRANT SELECT,INSERT,UPDATE ON public.owner_oidc_state TO of_owner_binding_writer_ci'))
            connection.execute(text('GRANT SELECT ON public.owner_oidc_state TO of_owner_binding_reader_ci'))
            connection.commit()
        self.denied(i.owner, """INSERT INTO public.owner_oidc_state(owner_principal_id,issuer,subject,revision,epoch,state)
            VALUES(:p,'https://synthetic.invalid/owner','missing',1,0,'active')""", {'p': missing}, code='23503')
        missing_writer = repository.TrustedOwnerBindingWriter(i.writer, expected_owner_principal_id=missing)
        try:
            missing_writer.initialize(issuer='https://synthetic.invalid/owner', subject='missing')
        except repository.OwnerBindingRepositoryError as error:
            require(error.code == 'state_rejected')
        else:
            require(False)
        require(self.state() == ((), ()))
        writer = repository.TrustedOwnerBindingWriter(i.writer, expected_owner_principal_id=principal)
        policy, binding = repository.bind_owner_reads(i.reader, expected_owner_principal_id=principal)
        first = writer.initialize(issuer='https://synthetic.invalid/owner', subject='synthetic-subject')
        require(first.revision == 1 and first.epoch == 0 and policy.load_current().enabled is False
                and binding.load_current(owner_principal_id=principal) == first)
        require(self.state()[1] == ((1, 0, 'active', False, 'synthetic-subject', 'https://synthetic.invalid/owner'),))
        self.denied(i.owner, 'DELETE FROM public.principals WHERE id=:p', {'p': principal}, code='23503')
        self.mark('restricted_writer_disabled_initialize_definer_history_fk_fresh_reads')
        self.receipt['stage'] = 'rotation_and_nonblocking_contention'
        observed = []
        def observe_lock(connection, cursor, statement, parameters, context, executemany):
            if statement.startswith('SELECT pg_catalog.pg_advisory_xact_lock'):
                require(self.execute(i.owner, 'SELECT pg_catalog.pg_try_advisory_xact_lock(:key)',
                                     {'key': repository._LOCK_KEY}) is False)
                observed.append(True)
        event.listen(i.writer, 'after_cursor_execute', observe_lock)
        try:
            second = writer.compare_update(first, issuer='https://synthetic.invalid/rotated',
                                           subject='rotated-subject', enabled=True)
        finally:
            event.remove(i.writer, 'after_cursor_execute', observe_lock)
        require(observed == [True] and (second.revision, second.epoch) == (2, 1))
        require(self.execute(i.owner, 'SELECT pg_catalog.pg_try_advisory_xact_lock(:key)',
                             {'key': repository._LOCK_KEY}) is True)
        try:
            writer.revoke(first)
        except repository.OwnerBindingRepositoryError as error:
            require(error.code == 'stale_write')
        else:
            require(False)
        require(policy.load_current().enabled is True and binding.load_current(owner_principal_id=principal) == second)
        self.mark('actual_lock_retained_nonblocking_contender_stale_cas_rotation')
        self.receipt['stage'] = 'injected_rollback_and_revocation'
        before = self.state()
        injected = []
        def interrupt_after_mutation(connection, cursor, statement, parameters, context, executemany):
            if statement.startswith('UPDATE public.owner_oidc_state'):
                require(cursor.rowcount == 1)
                injected.append(True)
                raise RuntimeError('Deliberate fixture rollback')
        event.listen(i.writer, 'after_cursor_execute', interrupt_after_mutation)
        try:
            try:
                writer.revoke(second)
            except repository.OwnerBindingRepositoryError as error:
                require(error.code == 'write_unconfirmed')
            else:
                require(False)
        finally:
            event.remove(i.writer, 'after_cursor_execute', interrupt_after_mutation)
        require(injected == [True] and self.state() == before)
        try:
            writer.revoke(second)
        except repository.OwnerBindingRepositoryError as error:
            require(error.code == 'write_unconfirmed')
        else:
            require(False)
        writer = repository.TrustedOwnerBindingWriter(i.writer, expected_owner_principal_id=principal)
        final = writer.revoke(second)
        require((final.revision, final.epoch, final.state) == (3, 2, 'revoked'))
        require(self.state()[1] == ((1, 0, 'active', False, 'synthetic-subject', 'https://synthetic.invalid/owner'),
            (2, 1, 'active', True, 'rotated-subject', 'https://synthetic.invalid/rotated'),
            (3, 2, 'revoked', False, 'rotated-subject', 'https://synthetic.invalid/rotated')))
        require(binding.load_current(owner_principal_id=principal) == final and policy.load_current().enabled is False)
        self.denied(i.owner, "UPDATE public.owner_oidc_state SET revision=revision+1,epoch=epoch+1 WHERE singleton=1", code='23514')
        self.mark('injected_post_mutation_rollback_latch_terminal_revocation')
        self.receipt['stage'] = 'privilege_denial'
        for engine in (i.writer, i.reader, i.outsider):
            for sql in ("""INSERT INTO public.owner_oidc_history
                            (revision,epoch,owner_principal_id,issuer,subject,state,enabled)
                            VALUES(999,999,:p,'https://synthetic.invalid/forbidden','forbidden','active',false)""",
                        'UPDATE public.owner_oidc_history SET enabled=false',
                        'DELETE FROM public.owner_oidc_history', 'TRUNCATE public.owner_oidc_history',
                        'DELETE FROM public.owner_oidc_state', 'TRUNCATE public.owner_oidc_state',
                        "UPDATE public.principals SET label='forbidden' WHERE id=:p"):
                self.denied(engine, sql, {'p': principal})
            for name in FUNCTIONS:
                self.denied(engine, 'SELECT public.' + name + '()')
        for engine in (i.reader, i.outsider):
            self.denied(engine, 'UPDATE public.owner_oidc_state SET enabled=false')
            self.denied(engine, """INSERT INTO public.owner_oidc_state
                (owner_principal_id,issuer,subject,revision,epoch,state,enabled)
                VALUES(:p,'https://synthetic.invalid/forbidden','forbidden',1,0,'active',false)""", {'p': principal})
        self.denied(i.outsider, 'SELECT * FROM public.owner_oidc_state')
        self.denied(i.owner, 'UPDATE public.owner_oidc_history SET enabled=false', code='23514')
        self.denied(i.owner, 'DELETE FROM public.owner_oidc_history', code='23514')
        self.receipt['stage'] = 'autocommit_refusal'
        # Explicit genuine native AUTOCOMMIT, restored by connection close; no
        # repository statement (including lock) may reach the SQLAlchemy event.
        dispatched = []
        def count_sql(*args):
            dispatched.append(True)
        autocommit_engine = i.writer.execution_options(isolation_level='AUTOCOMMIT')
        with self.connection(autocommit_engine) as connection:
            require(connection.connection.driver_connection.autocommit is True)
        event.listen(autocommit_engine, 'before_cursor_execute', count_sql)
        try:
            auto_writer = repository.TrustedOwnerBindingWriter(autocommit_engine, expected_owner_principal_id=principal)
            try:
                auto_writer.initialize(issuer='https://synthetic.invalid/owner', subject='autocommit-refused')
            except repository.OwnerBindingRepositoryError as error:
                require(error.code == 'state_unavailable')
            else:
                require(False)
        finally:
            event.remove(autocommit_engine, 'before_cursor_execute', count_sql)
        require(dispatched == [])
        with self.connection(i.writer) as connection:
            repository._native(connection, i.writer)
        with self.connection(i.owner) as connection:
            require(self.baseline(connection) == baseline)
        self.mark('reader_writer_public_denial_native_autocommit_refusal_original18_preserved')

    def run(self):
        i = self.inputs
        engines = (i.owner, i.writer, i.reader, i.outsider, i.fresh_owner)
        sinks = []
        control = None
        self.receipt['status'] = 'failed'
        try:
            require(len({id(engine) for engine in engines}) == 5)
            require(len({id(engine.pool) for engine in engines}) == 5)
            for engine in engines:
                sink = _OwnedLifecycleLog()
                sinks.append(sink)
                sink.install(engine)
                require(sink.active and not sink.failed)
            self.receipt['initial_checkouts'] = [engine.pool.checkedout() for engine in engines]
            require(self.receipt['initial_checkouts'] == [0] * 5)
            self.receipt['stage'] = 'qualification'
            self.qualify()
            self.exercise()
            self.receipt['status'] = 'passed_synthetic_postgres_only'
        except BaseException as error:
            if isinstance(error, (KeyboardInterrupt, SystemExit)):
                control = error
        finally:
            if self.retained_baseline is not None:
                try:
                    with self.connection(i.owner) as connection:
                        preserved = self.baseline(connection) == self.retained_baseline
                    self.receipt['original20_preserved'] = preserved
                    require(preserved)
                except BaseException as error:
                    self.failures.append('original_preservation')
                    if isinstance(error, (KeyboardInterrupt, SystemExit)):
                        control = control or error
            for engine in engines:
                try:
                    self.receipt['final_checkouts'].append(engine.pool.checkedout())
                except BaseException as error:
                    self.failures.append('pool_observation')
                    if isinstance(error, (KeyboardInterrupt, SystemExit)):
                        control = control or error
            if self.receipt['final_checkouts'] != self.receipt['initial_checkouts']:
                self.failures.append('checkout_mismatch')
            for sink in reversed(sinks):
                try:
                    originals = tuple(sink.originals)
                    sink.restore()
                    require(all(('logger' in vars(owner)) is local
                        and (not local or vars(owner)['logger'] is previous)
                        for owner, local, previous in originals))
                except BaseException as error:
                    self.failures.append('logger_restore')
                    if isinstance(error, (KeyboardInterrupt, SystemExit)):
                        control = control or error
                if sink.failed:
                    self.failures.append('pool_lifecycle_log')
            self.receipt['loggers_restored'] = not any(name == 'logger_restore' for name in self.failures)
            self.receipt['cleanup_failures'] = list(self.failures)
            if self.failures or control is not None:
                self.receipt['status'] = 'cancelled' if control is not None else 'failed'
        if control is not None:
            raise control
        return self.receipt


class OwnerBindingPostgresProof(unittest.TestCase):
    inputs = None
    receipt = None

    def test_opt_in_upgrade_fresh_privileges_and_transactions(self):
        require(type(self.inputs) is Inputs)
        proof = Proof(self.inputs)
        try:
            receipt = proof.run()
            require(receipt['status'] == 'passed_synthetic_postgres_only')
        finally:
            type(self).receipt = proof.receipt

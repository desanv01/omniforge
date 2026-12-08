"""Opt-in normal migration/env.py and real health-handler proof, Main injected.

No environment, engine construction, config, service, role or database creation.
Caller exclusively owns two fresh disposable databases/empty artifact roots and
all engines. This fixture owns only its checkouts and staged artifact directories.
"""
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import unittest
from uuid import uuid4

from sqlalchemy import inspect, text

from infra.core import migrate
from infra.core.doctor import _OwnedLifecycleLog
from services.api import db
from services.api.settings import Settings
from tests.integration.core.owner_binding import settle
from tests.integration.core.provider_diagnostics import ORIGINAL

UPGRADE_DB = 'omniforge_rebuild_owner_install_upgrade_ci'
FRESH_DB = 'omniforge_rebuild_owner_install_fresh_ci'


def require(value):
    if not value:
        raise AssertionError('Explicit owner install/health proof refused')


@dataclass(frozen=True, repr=False)
class Inputs:
    upgrade_settings: Settings
    upgrade_engine: object
    fresh_settings: Settings
    fresh_engine: object
    cluster: str


class Proof:
    def __init__(self, inputs):
        self.inputs = inputs
        self.failures = []
        self.baseline = None
        self.receipt = dict(status='failed', stage='admission', checks=[],
            initial_checkouts=[], final_checkouts=[], cleanup_failures=[],
            prior20_preserved=None, loggers_restored=False)

    @contextmanager
    def connection(self, engine):
        conn = engine.connect()
        error = None
        try:
            yield conn
        except BaseException as caught:
            error = caught
            raise
        finally:
            control = settle(conn, self.failures)
            if control is not None and not isinstance(error, (KeyboardInterrupt, SystemExit)):
                raise control

    def projection(self, conn):
        tables = (*ORIGINAL, 'provider_diagnostics', 'provider_diagnostic_rounds')
        require(len(tables) == len(set(tables)) == 20)
        return {name: tuple(conn.execute(text('SELECT md5(row_to_json(t)::text) FROM public.' + name + ' t ORDER BY 1')).scalars())
                for name in tables}

    def health(self, settings, engine, expected):
        from services.api.app import create_app
        app = create_app(settings, runtime_engine=engine, expected_migration=expected)
        require(app.state.engine is engine)
        require(not any(getattr(route, 'operation_id', None) == 'create_case_investigator_answer'
                        or '/investigator/answer' in getattr(route, 'path', '') for route in app.routes))
        route = next(route for route in app.routes if getattr(route, 'path', '') == '/api/v1/system/health')
        model = route.endpoint()  # Actual shipped handler; no network or fake model.
        require(model.ready is False and model.provider.status == model.scheduler.status == 'unverified'
                and model.artifacts.ready is True)
        return model

    def qualify(self):
        i = self.inputs
        require(type(i) is Inputs and type(i.cluster) is str and i.cluster.isdecimal())
        require(i.upgrade_engine is not i.fresh_engine and i.upgrade_engine.pool is not i.fresh_engine.pool)
        roots = []
        for settings, engine, database in ((i.upgrade_settings, i.upgrade_engine, UPGRADE_DB),
                                           (i.fresh_settings, i.fresh_engine, FRESH_DB)):
            db.admit_runtime_engine(settings, engine)
            require(engine.url.database == database and type(engine.url.port) is int and engine.url.host == '127.0.0.1'
                    and not engine.url.query)
            with self.connection(engine) as conn:
                db.admit_runtime_connection(settings, engine, conn)
                row = conn.execute(text("""SELECT current_database(),current_user,session_user,
                    (SELECT system_identifier::text FROM pg_catalog.pg_control_system()),
                    current_setting('server_version_num'),current_setting('statement_timeout'),
                    current_setting('lock_timeout'),current_setting('idle_in_transaction_session_timeout')""")).one()
                require(tuple(row) == (database, engine.url.username, engine.url.username,
                                       i.cluster, '160013', '5s', '1s', '5s'))
                require(inspect(conn).get_table_names(schema='public') == [])
            root = settings.artifact_root
            require(type(root) is type(Path()) and root.is_absolute() and root.resolve(strict=True) == root
                    and root.is_dir() and not root.is_symlink() and list(root.iterdir()) == [])
            for path in (root, *root.parents):
                require(not path.is_symlink() and not getattr(path.lstat(), 'st_file_attributes', 0) & 0x400)
            roots.append(root)
        require(roots[0] != roots[1] and roots[0] not in roots[1].parents and roots[1] not in roots[0].parents)
        for root in roots:
            for name in ('staging', 'blobs'):
                (root / name).mkdir()  # Exclusively supplied owned empty fixture roots only.
        self.receipt['checks'].append('explicit_pg16_empty_owned_runtime')

    def exercise(self):
        i = self.inputs
        self.receipt['stage'] = 'normal_0009'
        migrate.upgrade(settings=i.upgrade_settings, engine=i.upgrade_engine)
        old = self.health(i.upgrade_settings, i.upgrade_engine, db.MIGRATION)
        opted = self.health(i.upgrade_settings, i.upgrade_engine, db.OWNER_BINDING_MIGRATION)
        require(old.database.ready is True and old.migration_version == migrate.JOURNAL
                and opted.database.ready is False and opted.database.status == 'unavailable')
        with self.connection(i.upgrade_engine) as conn:
            principal = uuid4()
            conn.execute(text("INSERT INTO public.principals(id,label,token_hash) VALUES(:p,'synthetic install health',:h)"),
                         {'p': principal, 'h': hashlib.sha256(principal.bytes).hexdigest()})
            conn.commit()
            self.baseline = self.projection(conn)
        self.receipt['checks'].append('normal_default9_ready_explicit10_refuses_old9')
        self.receipt['stage'] = 'normal_0010_upgrade_repeat'
        for _ in range(2):
            migrate.upgrade(migrate.OWNER_BINDING, settings=i.upgrade_settings, engine=i.upgrade_engine)
            health = self.health(i.upgrade_settings, i.upgrade_engine, db.OWNER_BINDING_MIGRATION)
            require(health.database.ready is True and health.migration_version == migrate.OWNER_BINDING)
        historic = self.health(i.upgrade_settings, i.upgrade_engine, db.MIGRATION)
        require(historic.database.ready is False)
        try:
            migrate.upgrade(settings=i.upgrade_settings, engine=i.upgrade_engine)
        except RuntimeError:
            pass
        else:
            require(False)
        self.receipt['checks'].append('normal_explicit10_upgrade_repeat_default9_refusal')
        self.receipt['stage'] = 'normal_0010_fresh_repeat'
        for _ in range(2):
            migrate.upgrade(migrate.OWNER_BINDING, settings=i.fresh_settings, engine=i.fresh_engine)
            health = self.health(i.fresh_settings, i.fresh_engine, db.OWNER_BINDING_MIGRATION)
            require(health.database.ready is True and health.migration_version == migrate.OWNER_BINDING)
        with self.connection(i.fresh_engine) as conn:
            require(conn.execute(text('SELECT count(*) FROM public.owner_oidc_state')).scalar_one() == 0)
            require(conn.execute(text('SELECT count(*) FROM public.owner_oidc_history')).scalar_one() == 0)
        require(migrate.DEFAULT == db.MIGRATION == migrate.JOURNAL)
        self.receipt['checks'].append('normal_explicit10_fresh_repeat_no_identity_seed')

    def run(self):
        i = self.inputs
        engines = (i.upgrade_engine, i.fresh_engine)
        sinks = []
        control = None
        try:
            for engine in engines:
                sink = _OwnedLifecycleLog()
                sinks.append(sink)
                sink.install(engine)
                require(sink.active and not sink.failed)
            self.receipt['initial_checkouts'] = [engine.pool.checkedout() for engine in engines]
            require(self.receipt['initial_checkouts'] == [0, 0])
            self.qualify()
            self.exercise()
            self.receipt['status'] = 'passed_injected_normal_migration_health_only'
        except BaseException as error:
            if isinstance(error, (KeyboardInterrupt, SystemExit)):
                control = error
        finally:
            if self.baseline is not None:
                try:
                    with self.connection(i.upgrade_engine) as conn:
                        self.receipt['prior20_preserved'] = self.projection(conn) == self.baseline
                    require(self.receipt['prior20_preserved'])
                except BaseException as error:
                    self.failures.append('prior_preservation')
                    if isinstance(error, (KeyboardInterrupt, SystemExit)):
                        control = control or error
            for engine in engines:
                try:
                    self.receipt['final_checkouts'].append(engine.pool.checkedout())
                except BaseException as error:
                    self.failures.append('pool_observation')
                    if isinstance(error, (KeyboardInterrupt, SystemExit)):
                        control = control or error
            if self.receipt['final_checkouts'] != [0, 0]:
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
            self.receipt['loggers_restored'] = 'logger_restore' not in self.failures
            self.receipt['cleanup_failures'] = list(self.failures)
            if self.failures or control is not None:
                self.receipt['status'] = 'cancelled' if control is not None else 'failed'
        if control is not None:
            raise control
        return self.receipt


class OwnerBindingInstallHealthProof(unittest.TestCase):
    inputs = None
    receipt = None

    def test_opt_in_normal_migration_and_health(self):
        require(type(self.inputs) is Inputs)
        proof = Proof(self.inputs)
        try:
            require(proof.run()['status'] == 'passed_injected_normal_migration_health_only')
        finally:
            type(self).receipt = proof.receipt

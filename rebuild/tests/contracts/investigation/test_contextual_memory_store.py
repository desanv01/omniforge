"""Real new SQLite files under an explicit or test-owned isolated fixture root."""
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from infra.investigation import contextual_memory_store as memory
from packages.contracts.investigation import evidence_relations as relations
from tests.contracts.investigation.test_evidence_relations import CASE, ASSOCIATION, LOCATION, metadata


def sha(value): return hashlib.sha256(value).hexdigest()


class MemoryTests(unittest.TestCase):
    def setUp(self):
        explicit_root = os.environ.get('OMNIFORGE_MEMORY_TEST_ROOT')
        if explicit_root is None:
            owned_root = tempfile.TemporaryDirectory(prefix='of-context-memory-root-')
            self.root = Path(owned_root.name).resolve()
            def cleanup_root():
                owned_root.cleanup()
                self.assertFalse(self.root.exists())
            self.addCleanup(cleanup_root)
        else:
            self.root = Path(explicit_root)
        self.assertTrue(self.root.is_absolute() and self.root.resolve() == self.root and self.root.is_dir())
        self.temporary = tempfile.TemporaryDirectory(prefix='of-context-memory-', dir=self.root)
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name).resolve()
        self.assertEqual(self.directory.parent, self.root)
        self.path = self.directory / 'memory.sqlite'
        self.connections, self.stores = [], []
        self.namespace = str(uuid4())
        self.scope = memory.MemoryScope(str(uuid4()), str(CASE))
        self.source = self.make_source()
        self.entry = memory.DerivedEntry(str(uuid4()), self.source, b'synthetic derived context; not evidence')
        self.operation = str(uuid4())
        self.pin = memory.AuthorityPin('a'*64, 1, 1000)
        self.time = 100; self.calls = 0
        self.connection = self.connect()
        self.store = self.open(self.connection)

    def tearDown(self):
        try:
            for store in self.stores: store.close()
            for connection in self.connections:
                try:
                    active = connection.in_transaction
                    if active: connection.rollback()
                    self.assertFalse(active, 'fixture left an active transaction')
                except sqlite3.ProgrammingError: pass  # Explicitly closed in reopen test.
                finally: connection.close()
                with self.assertRaises(sqlite3.ProgrammingError): connection.execute('SELECT 1')
        finally:
            for connection in self.connections: connection.close()
            self.assertEqual(self.directory.parent, self.root)
            self.temporary.cleanup()
        self.assertFalse(self.directory.exists())

    def connect(self):
        connection = sqlite3.connect(self.path, isolation_level=None, timeout=0)
        self.addCleanup(connection.close)
        self.connections.append(connection)
        return connection

    def open(self, connection):
        store = memory.ContextualMemoryStore(connection, enabled=True, namespace_id=self.namespace)
        self.stores.append(store)
        return store

    def make_source(self, revision=1, provenance_revision='r1'):
        artifact, association, location = metadata()
        association = association.model_copy(update={'provenance': association.provenance.model_copy(update={'source_revision': provenance_revision})})
        selection = relations.declare_relation_selection(CASE, revision=revision,
            artifacts=(artifact,), associations=(association,), locations=(location,))
        return memory.admit_memory_source(selection, expected_case_id=str(CASE),
            expected_selection_sha256=selection.identity, association_id=str(ASSOCIATION), location_ids=(str(LOCATION),))

    def sql(self, statement, args=(), connection=None):
        cursor = (connection or self.connection).execute(statement, args)
        try: return cursor.fetchall()
        finally: cursor.close()

    def observe(self, check, source):
        self.calls += 1
        allowed = check.scope == self.scope and check.grant_sha256 == self.pin.grant_sha256
        if source is not None:
            self.assertEqual(source.identity, check.source_sha256)
        return memory.MemoryAdmission(check, allowed, True, self.time, 2000)

    def ports(self, **changes):
        values = dict(pin=self.pin, observe_access=self.observe, now_ms=lambda:self.time)
        values.update(changes); return values

    def update(self, entry=None, generation=0, operation=None, store=None, scope=None, **ports):
        return (store or self.store).update(scope or self.scope, entry or self.entry,
            operation_id=operation or self.operation, expected_generation=generation, **self.ports(**ports))

    def read(self, generation=1, source=None, scope=None, store=None, **ports):
        return (store or self.store).read(scope or self.scope, self.entry.entry_id, source or self.source,
            expected_generation=generation, **self.ports(**ports))

    def refused(self, action):
        with self.assertRaises(memory.MemoryStoreError) as caught: action()
        self.assertEqual(str(caught.exception), 'Scoped contextual memory unavailable.')
        self.assertIsNone(caught.exception.__context__); self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn('synthetic derived', str(caught.exception))

    def test_real_file_roundtrip_reopen_and_exact_source_provenance(self):
        receipt = self.update()
        self.assertEqual((receipt.generation, receipt.status), (1, 'committed'))
        value = self.read()
        self.assertEqual((value.payload, value.payload_sha256, value.observed_ms), (self.entry.payload, sha(self.entry.payload), 100))
        self.assertEqual(value.source_sha256, self.source.identity)
        self.assertNotIn('synthetic derived', repr(value))
        wire = self.sql('SELECT source FROM entries')[0][0]
        source_manifest = json.loads(json.loads(wire)[3])
        association = source_manifest['associations'][0]
        self.assertEqual(association['provenance']['source_revision'], 'r1')
        self.assertEqual(association['source_id'], str(metadata()[1].source_id))
        self.assertTrue(self.path.exists())
        self.store.close(); self.connection.close()
        reopened = self.open(self.connect())
        self.assertEqual(self.read(store=reopened).payload, self.entry.payload)
        self.assertEqual(self.path.stat().st_size <= memory.MAX_DATABASE_BYTES, True)

    def test_known_repeat_stale_cas_update_and_old_repeat_do_not_duplicate(self):
        first = self.update(); repeated = self.update()
        self.assertEqual((first.generation, repeated.generation, repeated.status), (1, 1, 'known_repeat'))
        changed = replace(self.entry, payload=b'new derived context')
        second = self.update(changed, generation=1, operation=str(uuid4()))
        self.assertEqual(second.generation, 2)
        self.refused(lambda:self.update())
        self.refused(lambda:self.read(generation=1))
        self.assertEqual(self.read(generation=2).payload, changed.payload)
        self.assertEqual(self.sql('SELECT count(*) FROM entries'), [(1,)])

    def test_known_repeat_rechecks_stored_effect_instead_of_acknowledging_corruption(self):
        self.update()
        self.sql('UPDATE entries SET payload=? WHERE id=?', (b'corrupted synthetic bytes', self.entry.entry_id))
        self.refused(lambda:self.update())
        self.refused(lambda:self.read())
        self.assertEqual(self.sql('SELECT generation FROM heads'), [(1,)])

    def test_final_generation_remains_readable_but_cannot_wrap_or_mutate(self):
        with patch.object(memory, 'MAX_GENERATION', 2):
            self.update()
            self.update(generation=1, operation=str(uuid4()))
            self.assertEqual(self.read(generation=2).payload, self.entry.payload)
            self.refused(lambda:self.update(generation=2, operation=str(uuid4())))
            self.assertEqual(self.sql('SELECT generation FROM heads'), [(2,)])

    def test_revoked_or_hidden_source_never_releases_or_mutates_payload(self):
        self.update()
        def hidden(check, source):
            result = self.observe(check, source)
            return replace(result, source_current=False) if source is not None else result
        self.refused(lambda:self.read(observe_access=hidden))
        self.refused(lambda:self.update(replace(self.entry, payload=b'blocked'), generation=1,
            operation=str(uuid4()), observe_access=hidden))
        def revoked(check, source): return replace(self.observe(check, source), allowed=False)
        self.refused(lambda:self.read(observe_access=revoked))
        self.assertEqual(self.read().payload, self.entry.payload)

    def test_cross_case_workspace_denial_and_collision_leave_original_intact(self):
        self.update()
        foreign_case = memory.MemoryScope(self.scope.workspace_id, str(uuid4()))
        foreign_workspace = memory.MemoryScope(str(uuid4()), self.scope.case_id)
        for scope in (foreign_case, foreign_workspace):
            self.refused(lambda:self.read(scope=scope))
            self.refused(lambda:self.update(generation=1, scope=scope, operation=str(uuid4())))
        # Even a legitimately separately authorized workspace cannot adopt the
        # same globally stable entry ID, including with expected generation0.
        def allowed_other(check, source): return memory.MemoryAdmission(check, True, True, 100, 2000)
        self.refused(lambda:self.update(scope=foreign_workspace, operation=str(uuid4()), observe_access=allowed_other))
        self.assertEqual(self.read().payload, self.entry.payload)
        self.assertEqual(self.sql('SELECT count(*) FROM heads'), [(1,)])

    def test_stale_source_and_current_revision_update_are_explicit(self):
        self.update()
        fresh = self.make_source(revision=2, provenance_revision='r2')
        self.assertNotEqual(fresh.identity, self.source.identity)
        self.refused(lambda:self.read(source=fresh))
        self.update(replace(self.entry, source=fresh, payload=b'updated source context'), generation=1, operation=str(uuid4()))
        self.refused(lambda:self.read(generation=2))
        self.assertEqual(self.read(generation=2, source=fresh).payload, b'updated source context')

    def test_same_source_update_replay_domain_and_general_revision_compatibility(self):
        def manual(entry, generation, operation):
            return self.store.update_same_source(self.scope, entry, operation_id=operation,
                expected_generation=generation, **self.ports())
        self.update()
        self.refused(lambda:manual(self.entry, 0, self.operation))
        operation = str(uuid4())
        self.assertEqual(manual(self.entry, 1, operation).generation, 2)
        self.assertEqual(manual(self.entry, 1, operation).status, 'known_repeat')
        self.refused(lambda:self.update(generation=1, operation=operation))
        fresh = self.make_source(revision=2, provenance_revision='r2')
        changed = replace(self.entry, source=fresh, payload=b'fresh revision')
        self.refused(lambda:manual(changed, 2, str(uuid4())))
        self.assertEqual(self.read(generation=2).payload, self.entry.payload)
        self.assertEqual(self.update(changed, generation=2, operation=str(uuid4())).generation, 3)
        self.assertEqual(self.read(generation=3, source=fresh).payload, changed.payload)

    def test_revocation_after_staging_rolls_back_whole_operation(self):
        self.calls = 0
        def revoked(check, source):
            result = self.observe(check, source)
            return replace(result, allowed=False) if self.calls == 3 else result
        self.refused(lambda:self.update(observe_access=revoked))
        self.assertFalse(self.connection.in_transaction)
        self.assertEqual(self.sql('SELECT count(*) FROM entries'), [(0,)])
        self.assertEqual(self.sql('SELECT count(*) FROM heads'), [(0,)])
        self.assertEqual(self.update().generation, 1)

    def test_failed_actual_commit_rolls_back_and_latches_without_duplicate(self):
        def deny_commit(action, first, second, database, trigger):
            return sqlite3.SQLITE_DENY if action == sqlite3.SQLITE_TRANSACTION and first == 'COMMIT' else sqlite3.SQLITE_OK
        self.connection.set_authorizer(deny_commit)
        self.refused(lambda:self.update())
        self.connection.set_authorizer(None)
        self.assertFalse(self.connection.in_transaction)
        self.assertEqual(self.sql('SELECT count(*) FROM entries'), [(0,)])
        self.refused(lambda:self.update())  # Latched handle cannot automatically retry.
        reopened = self.open(self.connection)
        self.assertEqual(self.update(store=reopened).generation, 1)
        self.assertEqual(self.sql('SELECT count(*) FROM entries'), [(1,)])

    def test_successful_commit_but_lost_observation_ack_requires_requalification(self):
        self.calls = 0
        def lost_ack(check, source):
            result = self.observe(check, source)
            if self.calls == 5: raise RuntimeError('PRIVATE post-commit port diagnostics')
            return result
        self.refused(lambda:self.update(observe_access=lost_ack))
        self.assertFalse(self.connection.in_transaction)
        self.assertEqual(self.sql('SELECT generation FROM heads'), [(1,)])
        self.refused(lambda:self.read())
        reopened = self.open(self.connect())
        receipt = self.update(store=reopened)
        self.assertEqual((receipt.status, receipt.generation), ('known_repeat', 1))
        self.assertEqual(self.read(store=reopened).payload, self.entry.payload)
        self.assertEqual(self.sql('SELECT count(*) FROM entries'), [(1,)])

    def test_real_competing_connection_lock_refusal_and_cas(self):
        other_connection = self.connect(); other = self.open(other_connection)
        self.sql('BEGIN IMMEDIATE')
        self.refused(lambda:self.update(store=other))
        self.assertFalse(other_connection.in_transaction)
        self.connection.rollback()
        self.assertEqual(self.update().generation, 1)
        self.refused(lambda:self.update(store=other, operation=str(uuid4())))
        self.assertEqual(self.read(store=other).payload, self.entry.payload)

    def test_true_tombstone_repeat_no_read_no_resurrection_reopen(self):
        self.update()
        operation = str(uuid4())
        args = dict(operation_id=operation, expected_generation=1, **self.ports())
        receipt = self.store.delete(self.scope, self.entry.entry_id, self.source, **args)
        self.assertEqual(receipt.generation, 2)
        self.assertEqual(self.store.delete(self.scope, self.entry.entry_id, self.source, **args).status, 'known_repeat')
        self.assertEqual(self.sql('SELECT state,source,source_sha,payload,payload_sha FROM entries'), [('deleted', None, None, None, None)])
        self.refused(lambda:self.read(generation=2))
        self.refused(lambda:self.update(generation=2, operation=str(uuid4())))
        reopened = self.open(self.connect())
        self.refused(lambda:self.update(generation=2, operation=str(uuid4()), store=reopened))
        self.assertEqual(self.sql('SELECT generation FROM heads'), [(2,)])

    def test_atomic_deterministic_rebuild_and_hidden_omitted_source_rollback(self):
        self.update()
        replacement = memory.DerivedEntry(str(uuid4()), self.source, b'fresh deterministic derived bytes')
        operation = str(uuid4())
        result = self.store.rebuild(self.scope, (replacement,), operation_id=operation, expected_generation=1, **self.ports())
        self.assertEqual(result.generation, 2)
        self.assertEqual(self.sql('SELECT id,state FROM entries ORDER BY id'), sorted([(self.entry.entry_id, 'deleted'), (replacement.entry_id, 'live')]))
        repeat = self.store.rebuild(self.scope, (replacement,), operation_id=operation, expected_generation=1, **self.ports())
        self.assertEqual(repeat.status, 'known_repeat')
        same = self.store.rebuild(self.scope, (replacement,), operation_id=str(uuid4()), expected_generation=2, **self.ports())
        self.assertEqual(same.generation, 3)
        self.assertEqual(self.sql("SELECT source_sha,payload_sha FROM entries WHERE state='live'"), [(self.source.identity, sha(replacement.payload))])
        self.refused(lambda:self.store.rebuild(self.scope, (self.entry,), operation_id=str(uuid4()), expected_generation=3, **self.ports()))
        def hidden(check, source): return replace(self.observe(check, source), source_current=source is None)
        self.refused(lambda:self.store.rebuild(self.scope, (), operation_id=str(uuid4()), expected_generation=3, **self.ports(observe_access=hidden)))
        self.assertEqual(self.sql('SELECT generation FROM heads'), [(3,)])
        self.assertEqual(self.sql("SELECT count(*) FROM entries WHERE state='live'"), [(1,)])

    def test_reentry_deadline_forged_metadata_and_changed_pragmas_refuse(self):
        reentered = []
        def observe(check, source):
            if not reentered:
                reentered.append(True)
                self.refused(lambda:self.update(operation=str(uuid4())))
            return self.observe(check, source)
        self.assertEqual(self.update(observe_access=observe).generation, 1)
        def expired(check, source):
            result = self.observe(check, source); self.time = 1000
            return result
        self.refused(lambda:self.read(observe_access=expired))
        self.time = 100
        forged = object.__new__(memory.MemorySource)
        self.refused(lambda:self.read(source=forged))
        self.refused(lambda:self.update(replace(self.entry, payload=b'x'*4097), generation=1, operation=str(uuid4())))
        self.sql('PRAGMA trusted_schema=ON')
        self.refused(lambda:self.read())
        self.sql('PRAGMA trusted_schema=OFF')
        self.assertEqual(self.read().payload, self.entry.payload)

    def test_default_off_wrong_namespace_and_borrowed_transaction_are_refused(self):
        disabled = memory.ContextualMemoryStore()
        self.refused(lambda:self.update(store=disabled))
        self.assertEqual(self.sql('PRAGMA max_page_count'), [(512,)])
        self.assertEqual(self.sql('PRAGMA journal_mode'), [('delete',)])
        self.refused(lambda:memory.ContextualMemoryStore(self.connection, enabled=True, namespace_id=str(uuid4())))
        self.sql('BEGIN')
        self.refused(lambda:self.update())
        self.assertTrue(self.connection.in_transaction)  # Never rolls back a borrowed preexisting TX.
        self.connection.rollback()
        self.assertEqual(self.update().generation, 1)


if __name__ == '__main__': unittest.main()

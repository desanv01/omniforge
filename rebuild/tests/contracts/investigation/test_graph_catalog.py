"""Real owned temporary SQLite files; independently declared synthetic access."""
from dataclasses import replace
from pathlib import Path
import sqlite3
import tempfile
import unittest
from uuid import uuid4

from infra.investigation import graph_catalog as catalog
from services.api.streams import PrincipalContext
from tests.contracts.investigation import test_evidence_graph_traversal as fixtures


class CatalogTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='of-graph-catalog-')
        self.root = Path(self.temporary.name).resolve()
        self.addCleanup(self.temporary.cleanup)
        self.path = self.root/'catalog.sqlite'
        self.connections = []; self.catalogs = []
        self.namespace = str(uuid4()); self.principal = PrincipalContext(uuid4(), 'a'*64)
        self.fixture = fixtures.TraversalTests(); self.fixture.setUp()
        self.case = str(fixtures.CASE)
        self.selection, self.visibility = self.fixture.selected, self.fixture.visibility
        self.declarations = (self.fixture.edge(1),)
        self.connection = self.connect(); self.catalog = self.open(self.connection)
        self.allowed = True; self.calls = []; self.time = 100

    def connect(self):
        connection = sqlite3.connect(self.path, isolation_level=None, timeout=0)
        self.connections.append(connection); self.addCleanup(connection.close)
        return connection

    def open(self, connection):
        value = catalog.GraphCatalog(connection, enabled=True, namespace_id=self.namespace)
        self.catalogs.append(value); self.addCleanup(value.close)
        return value

    def tearDown(self):
        try:
            for value in self.catalogs: value.close()
            for connection in self.connections:
                try: self.assertFalse(connection.in_transaction)
                except sqlite3.ProgrammingError: pass
                connection.close()
                with self.assertRaises(sqlite3.ProgrammingError): connection.execute('SELECT 1')
        finally:
            for connection in self.connections: connection.close()
            self.temporary.cleanup()
        self.assertFalse(self.root.exists())

    def observe(self, check):
        self.calls.append(check)
        allowed = (self.allowed and check.case_id == self.case
            and check.principal_id == str(self.principal.principal_id)
            and check.token_digest == self.principal.token_digest
            and check.grant_sha256 == 'b'*64 and check.access_revision == 1)
        return catalog.CatalogAccess(check.request_sha256, True, allowed, self.time, 2000)

    def context(self, head=None, **changes):
        values = dict(principal=self.principal, case_id=self.case, expected_head_sha256=head,
            grant_sha256='b'*64, access_revision=1, deadline_ms=1000,
            observe_current=self.observe, now_ms=lambda:self.time)
        values.update(changes); return values

    def prepare(self, generation=1, selection=None, visibility=None):
        selected = selection or self.selection
        return catalog.prepare_catalog_receipt(selected, self.declarations, visibility or self.visibility,
            expected_case_id=self.case, expected_selection_sha256=selected.identity, generation=generation)

    def publish(self, *, generation=1, previous=None, selection=None, visibility=None, store=None, **changes):
        selected = selection or self.selection; visible = visibility or self.visibility
        receipt = self.prepare(generation, selected, visible)
        return (store or self.catalog).publish(selected, self.declarations, visible,
            expected_selection_sha256=selected.identity, generation=generation,
            expected_receipt_sha256=receipt.receipt_sha256, **self.context(previous, **changes))

    def refused(self, action):
        with self.assertRaises(catalog.GraphCatalogError) as caught: action()
        self.assertEqual(str(caught.exception), 'Current graph catalog unavailable.')
        self.assertIsNone(caught.exception.__context__); self.assertIsNone(caught.exception.__cause__)

    def test_roundtrip_reopen_canonical_ids_visibility_and_idempotent_repeat(self):
        prepared = self.prepare(); receipt = self.publish()
        self.assertEqual(receipt, prepared)
        self.assertEqual(self.publish(), receipt)
        snapshot = self.catalog.read(**self.context(receipt.receipt_sha256))
        self.assertEqual(snapshot.selection.identity, self.selection.identity)
        self.assertEqual(snapshot.declarations, self.declarations)
        self.assertEqual(snapshot.visibility.identity, self.visibility.identity)
        self.assertNotIn(self.principal.token_digest, repr(self.calls[0]))
        self.catalog.close(); self.connection.close()
        reopened = self.open(self.connect())
        self.assertEqual(reopened.read(**self.context(receipt.receipt_sha256)), snapshot)
        self.assertLessEqual(self.path.stat().st_size, 16*1024*1024)

    def test_generation_cas_delayed_pin_and_explicit_visibility_narrowing(self):
        first = self.publish()
        visible = replace(self.visibility, location_ids=())
        second = self.publish(generation=2, previous=first.receipt_sha256, visibility=visible)
        self.refused(lambda:self.catalog.read(**self.context(first.receipt_sha256)))
        self.refused(lambda:self.publish(generation=2, previous=first.receipt_sha256))
        current = self.catalog.read(**self.context(second.receipt_sha256))
        self.assertEqual(current.visibility.location_ids, ())
        self.assertEqual(current.receipt.generation, 2)

    def test_terminal_revocation_clears_body_and_never_resurrects(self):
        first = self.publish()
        revoked = self.catalog.revoke(**self.context(first.receipt_sha256))
        self.assertEqual((revoked.state, revoked.generation, revoked.body_sha256), ('revoked', 2, None))
        cursor = self.connection.execute('SELECT body FROM heads')
        try: self.assertEqual(cursor.fetchall(), [(None,)])
        finally: cursor.close()
        for pin in (first.receipt_sha256, revoked.receipt_sha256):
            self.refused(lambda:self.catalog.read(**self.context(pin)))
        self.refused(lambda:self.publish(generation=3, previous=revoked.receipt_sha256))
        reopened = self.open(self.connect())
        self.refused(lambda:self.publish(generation=3, previous=revoked.receipt_sha256, store=reopened))

    def test_missing_adapter_foreign_scope_revoked_grant_and_forged_inputs(self):
        self.refused(lambda:catalog.GraphCatalog().read(**self.context()))
        self.refused(lambda:self.publish(observe_current=None))
        self.refused(lambda:self.publish(case_id=str(uuid4())))
        self.refused(lambda:self.publish(principal=PrincipalContext(uuid4(), 'c'*64)))
        self.refused(lambda:self.publish(access_revision=2))
        self.allowed = False; self.refused(lambda:self.publish()); self.allowed = True
        bad = replace(self.visibility, location_ids=(str(uuid4()),))
        self.refused(lambda:self.prepare(visibility=bad))
        receipt = self.prepare()
        self.refused(lambda:self.catalog.publish(self.selection, self.declarations, self.visibility,
            expected_selection_sha256='0'*64, generation=1,
            expected_receipt_sha256=receipt.receipt_sha256, **self.context()))
        self.assertEqual(self.publish().generation, 1)

    def test_current_revocation_after_staging_rolls_back_before_commit(self):
        calls = []
        def revoked(check):
            calls.append(check); result = self.observe(check)
            return replace(result, allowed=False) if len(calls) == 2 else result
        self.refused(lambda:self.publish(observe_current=revoked))
        self.assertFalse(self.connection.in_transaction)
        self.assertEqual(self.publish().generation, 1)

    def test_postcommit_uncertainty_latches_and_fresh_qualification_reconciles(self):
        calls = []
        def lost(check):
            calls.append(check)
            if len(calls) == 3: raise RuntimeError('PRIVATE source diagnostics')
            return self.observe(check)
        self.refused(lambda:self.publish(observe_current=lost))
        self.refused(lambda:self.publish())
        reopened = self.open(self.connect())
        receipt = self.publish(store=reopened)
        self.assertEqual(receipt.generation, 1)
        self.assertEqual(reopened.read(**self.context(receipt.receipt_sha256)).receipt, receipt)

    def test_real_commit_refusal_and_competing_connection_preserve_head(self):
        other_connection = self.connect(); other = self.open(other_connection)
        self.connection.execute('BEGIN IMMEDIATE').close()
        self.refused(lambda:self.publish(store=other))
        self.connection.rollback()
        def deny(action, first, second, database, trigger):
            return sqlite3.SQLITE_DENY if action == sqlite3.SQLITE_TRANSACTION and first == 'COMMIT' else sqlite3.SQLITE_OK
        self.connection.set_authorizer(deny)
        self.refused(lambda:self.publish())
        self.connection.set_authorizer(None)
        self.refused(lambda:self.publish())
        self.assertEqual(self.publish(store=other).generation, 1)

    def test_mid_read_denial_and_malformed_observation_no_release_or_hooks(self):
        receipt = self.publish(); calls = []
        def revoke(check):
            calls.append(check)
            return replace(self.observe(check), allowed=len(calls) != 3)
        self.refused(lambda:self.catalog.read(**self.context(receipt.receipt_sha256, observe_current=revoke)))
        reopened = self.open(self.connect())
        def forged(check): return object.__new__(catalog.CatalogAccess)
        self.refused(lambda:reopened.read(**self.context(receipt.receipt_sha256, observe_current=forged)))
        self.assertEqual(reopened.read(**self.context(receipt.receipt_sha256)).receipt, receipt)

    def test_borrowed_transaction_configuration_and_wrong_namespace_refuse(self):
        self.refused(lambda:catalog.GraphCatalog(self.connection, enabled=True, namespace_id=str(uuid4())))
        self.connection.execute('BEGIN').close()
        self.refused(lambda:self.publish())
        self.assertTrue(self.connection.in_transaction); self.connection.rollback()
        self.connection.execute('PRAGMA trusted_schema=ON').close()
        self.refused(lambda:self.publish())
        self.connection.execute('PRAGMA trusted_schema=OFF').close()
        self.assertEqual(self.publish().generation, 1)


if __name__ == '__main__': unittest.main()

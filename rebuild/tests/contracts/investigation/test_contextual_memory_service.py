"""Synthetic current authority composed with real owned temporary SQLite."""
from dataclasses import replace
from pathlib import Path
import sqlite3
import tempfile
import unittest
from uuid import uuid4

from infra.investigation import contextual_memory_store as memory
from packages.contracts.investigation import evidence_relations as relations
from services.api import contextual_memory as service
from services.api.streams import PrincipalContext
from tests.contracts.investigation.test_evidence_relations import CASE, ASSOCIATION, LOCATION, metadata


class ManualMemoryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='of-manual-memory-')
        self.root = Path(self.temporary.name).resolve()
        self.addCleanup(self.temporary.cleanup)
        self.connection = sqlite3.connect(self.root/'derived.sqlite', isolation_level=None, timeout=0)
        self.addCleanup(self.connection.close)
        self.store = memory.ContextualMemoryStore(self.connection, enabled=True, namespace_id=str(uuid4()))
        self.addCleanup(self.store.close)
        self.principal = PrincipalContext(uuid4(), 'a'*64)
        self.workspace = str(uuid4())
        artifact, association, location = metadata()
        selection = relations.declare_relation_selection(CASE, revision=1,
            artifacts=(artifact,), associations=(association,), locations=(location,))
        source = memory.admit_memory_source(selection, expected_case_id=str(CASE),
            expected_selection_sha256=selection.identity, association_id=str(ASSOCIATION),
            location_ids=(str(LOCATION),))
        self.reference = service.MemorySourceReference(selection, selection.identity,
            str(ASSOCIATION), (str(LOCATION),), source.identity)
        self.request = service.ManualMemoryRequest('update', str(uuid4()), str(uuid4()), 0,
            self.reference, b'benign manual derived note')
        self.queries = []
        self.bound = self.bind()

    def tearDown(self):
        self.assertFalse(self.connection.in_transaction)
        self.store.close(); self.connection.close()
        with self.assertRaises(sqlite3.ProgrammingError):
            self.connection.execute('SELECT 1')
        self.temporary.cleanup()
        self.assertFalse(self.root.exists())

    def observe(self, query, source):
        self.queries.append(query)
        allowed = (query.principal_id == str(self.principal.principal_id)
            and query.token_digest == self.principal.token_digest
            and query.workspace_id == self.workspace and query.case_id == str(CASE)
            and query.grant_sha256 == 'b'*64 and query.access_revision == 7
            and query.operation in ('read', 'update', 'delete'))
        if source is not None:
            allowed = allowed and source.identity == self.reference.expected_source_sha256
        return service.CurrentMemoryObservation(query.query_sha256, True, allowed, True, 100, 2000)

    def bind(self, **overrides):
        options = dict(enabled=True, store=self.store, principal=self.principal,
            workspace_id=self.workspace, case_id=str(CASE), grant_sha256='b'*64,
            access_revision=7, deadline_ms=1000, observe_current=self.observe, now_ms=lambda:100)
        options.update(overrides)
        return service.ManualMemoryService(**options)

    def read(self, generation=1):
        return replace(self.request, operation='read', operation_id=self.request.entry_id,
            expected_generation=generation, payload=None)

    def refused(self, action):
        with self.assertRaises(service.ContextualMemoryError) as caught:
            action()
        self.assertEqual(str(caught.exception), 'Manual contextual memory unavailable.')
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)

    def test_manual_update_repeat_read_delete_and_terminal_tombstone(self):
        first = self.bound.execute(self.request)
        self.assertEqual((first.generation, first.status), (1, 'committed'))
        self.assertEqual(self.bound.execute(self.request).status, 'known_repeat')
        value = self.bound.execute(self.read())
        self.assertEqual(value.payload, self.request.payload)
        self.assertEqual(value.semantics, 'derived_context_not_evidence_or_graph_truth')
        self.assertNotIn(self.principal.token_digest, repr(self.queries[0]))
        deletion = replace(self.request, operation='delete', operation_id=str(uuid4()),
            expected_generation=1, payload=None)
        self.assertEqual(self.bound.execute(deletion).generation, 2)
        self.assertEqual(self.bound.execute(deletion).status, 'known_repeat')
        self.refused(lambda:self.bound.execute(self.read(2)))
        self.refused(lambda:self.bound.execute(replace(self.request, expected_generation=2, operation_id=str(uuid4()))))

    def test_default_off_and_missing_authority_adapter_fail_closed(self):
        self.refused(lambda:service.ManualMemoryService().execute(self.request))
        self.refused(lambda:self.bind(observe_current=None))
        self.refused(lambda:self.bind(now_ms=None))
        self.refused(lambda:self.bind(enabled=1))
        self.assertEqual(self.queries, [])

    def test_denied_original_source_cannot_be_overwritten_using_allowed_other_source(self):
        self.bound.execute(self.request)
        artifact, association, location = metadata()
        association = association.model_copy(update={'provenance':
            association.provenance.model_copy(update={'source_revision': 'independent-source-B'})})
        selection = relations.declare_relation_selection(CASE, revision=2,
            artifacts=(artifact,), associations=(association,), locations=(location,))
        source_b = memory.admit_memory_source(selection, expected_case_id=str(CASE),
            expected_selection_sha256=selection.identity, association_id=str(ASSOCIATION),
            location_ids=(str(LOCATION),))
        reference_b = service.MemorySourceReference(selection, selection.identity,
            str(ASSOCIATION), (str(LOCATION),), source_b.identity)
        def snapshot():
            cursor = self.connection.execute('SELECT source,source_sha,payload,payload_sha,revision FROM entries')
            try:
                row = cursor.fetchone()
            finally:
                cursor.close()
            cursor = self.connection.execute('SELECT generation,operation,request FROM heads')
            try:
                return row, cursor.fetchone()
            finally:
                cursor.close()
        before = snapshot()
        seen_sources = []
        def only_b(query, source):
            if source is not None:
                seen_sources.append(source.identity)
            allowed = source is None or source.identity == source_b.identity
            return service.CurrentMemoryObservation(query.query_sha256, True, allowed, allowed, 100, 2000)
        restricted = self.bind(observe_current=only_b)
        self.refused(lambda:restricted.execute(self.read()))  # Original A is denied.
        attempted = replace(self.request, source=reference_b, expected_generation=1,
            operation_id=str(uuid4()), payload=b'B must not replace A')
        self.refused(lambda:restricted.execute(attempted))
        self.assertIn(source_b.identity, seen_sources)  # B itself was allowed.
        self.assertEqual(snapshot(), before)
        self.assertEqual(self.bound.execute(self.read()).payload, self.request.payload)

    def test_authenticated_principal_and_cross_scope_grant_are_independent(self):
        other = PrincipalContext(uuid4(), 'c'*64)
        for overrides in (dict(principal=other), dict(workspace_id=str(uuid4())),
                dict(case_id=str(uuid4())), dict(grant_sha256='d'*64), dict(access_revision=8)):
            bound = self.bind(**overrides)
            self.refused(lambda:bound.execute(self.request))
        self.assertEqual(self.bound.execute(self.request).generation, 1)

    def test_stale_selection_source_and_generation_refuse(self):
        for reference in (replace(self.reference, expected_selection_sha256='0'*64),
                replace(self.reference, expected_source_sha256='0'*64),
                replace(self.reference, location_ids=(str(uuid4()),))):
            self.refused(lambda:self.bound.execute(replace(self.request, source=reference)))
        self.assertEqual(self.queries, [])
        self.bound.execute(self.request)
        self.refused(lambda:self.bound.execute(replace(self.request, operation_id=str(uuid4()))))
        self.refused(lambda:self.bound.execute(self.read(0)))

    def test_no_unadmitted_operation_or_malformed_request_reaches_adapter(self):
        for request in (replace(self.request, operation='rebuild'), replace(self.request, operation='execute'),
                replace(self.request, payload=b'x'*4097), replace(self.request, expected_generation=True),
                replace(self.read(), payload=b'unwanted'), replace(self.read(), operation_id=str(uuid4())),
                object.__new__(service.ManualMemoryRequest)):
            self.refused(lambda:self.bound.execute(request))
        self.assertEqual(self.queries, [])

    def test_revoked_hidden_expired_and_mismatched_observations_refuse(self):
        self.bound.execute(self.request)
        for changes in (dict(authenticated=False), dict(allowed=False), dict(source_current=False),
                dict(query_sha256='0'*64), dict(observed_ms=99), dict(expires_ms=100),
                dict(allowed=1), dict(source_current=1)):
            def observe(query, source):
                return replace(self.observe(query, source), **changes)
            self.refused(lambda:self.bind(observe_current=observe).execute(self.read()))
        self.assertEqual(self.bound.execute(self.read()).payload, self.request.payload)

    def test_revocation_after_staging_rolls_back_and_postcommit_denial_latches(self):
        calls = []
        def precommit(query, source):
            calls.append(query)
            return replace(self.observe(query, source), allowed=len(calls) != 3)
        self.refused(lambda:self.bind(observe_current=precommit).execute(self.request))
        self.assertEqual(self.bound.execute(self.request).generation, 1)
        changed = replace(self.request, expected_generation=1, operation_id=str(uuid4()), payload=b'changed note')
        calls.clear()
        def postcommit(query, source):
            calls.append(query)
            return replace(self.observe(query, source), allowed=len(calls) != 5)
        self.refused(lambda:self.bind(observe_current=postcommit).execute(changed))
        self.refused(lambda:self.bound.execute(self.read(2)))
        # Fresh explicit store qualification reconciles the durable operation.
        self.store.close()
        self.store = memory.ContextualMemoryStore(self.connection, enabled=True,
            namespace_id=self.queries[0].namespace_id)
        self.addCleanup(self.store.close)
        self.bound = self.bind()
        self.assertEqual(self.bound.execute(changed).status, 'known_repeat')
        self.assertEqual(self.bound.execute(self.read(2)).payload, changed.payload)

    def test_adapter_diagnostics_forged_observation_and_reentry_are_detached(self):
        def broken(query, source):
            raise RuntimeError('PRIVATE bearer and source diagnostics')
        self.refused(lambda:self.bind(observe_current=broken).execute(self.request))
        def forged(query, source):
            return object.__new__(service.CurrentMemoryObservation)
        self.refused(lambda:self.bind(observe_current=forged).execute(self.request))
        reentered = []
        def reentry(query, source):
            if not reentered:
                reentered.append(True)
                self.refused(lambda:bound.execute(self.request))
            return self.observe(query, source)
        bound = self.bind(observe_current=reentry)
        self.assertEqual(bound.execute(self.request).generation, 1)


if __name__ == '__main__':
    unittest.main()

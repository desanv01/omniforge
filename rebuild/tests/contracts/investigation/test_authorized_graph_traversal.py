"""Synthetic fresh authority with the real borrowed SQLite graph catalog."""
from dataclasses import replace
import unittest

from infra.investigation import authorized_graph_traversal as service
from tests.contracts.investigation import test_graph_catalog as fixtures


class AuthorizedGraphTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.CatalogTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.addCleanup(self.fixture.tearDown)
        self.receipt = self.fixture.publish()
        self.calls = 0

    def observe(self, query):
        self.calls += 1
        self.assertEqual(query.head_sha256, self.receipt.receipt_sha256)
        self.assertEqual(query.principal_id, str(self.fixture.principal.principal_id))
        return service.CurrentVisibility(query.identity, True, True, self.fixture.visibility, 100, 2000)

    def run_graph(self, **changes):
        f = self.fixture
        values = dict(enabled=True, store=f.catalog, principal=f.principal, case_id=f.case,
            expected_head_sha256=self.receipt.receipt_sha256, expected_selection_sha256=f.selection.identity,
            grant_sha256='b'*64, access_revision=1, deadline_ms=1000,
            observe_catalog=f.observe, observe_visibility=self.observe, now_ms=lambda:100,
            start=f.fixture.node(0), direction='outgoing', modes=('declared',), radius=4,
            node_limit=64, edge_limit=64)
        values.update(changes)
        return service.traverse_authorized_graph(**values)

    def refused(self, action):
        with self.assertRaises(service.AuthorizedGraphError) as caught: action()
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)
        self.assertEqual(str(caught.exception), 'Authorized graph unavailable.')

    def test_real_catalog_traversal_exact_pins_determinism_and_redaction(self):
        result = self.run_graph()
        self.assertEqual(result, self.run_graph())
        self.assertEqual(result.head_sha256, self.receipt.receipt_sha256)
        self.assertEqual(result.selection_sha256, self.fixture.selection.identity)
        self.assertEqual(len(result.traversal.steps), 1)
        self.assertEqual(result.traversal.steps[0].edge.truth, 'unknown')
        self.assertNotIn(b'node0.txt', result.traversal.metadata_json)
        self.assertNotIn(b'origin-0', result.traversal.metadata_json)
        self.assertGreater(self.calls, 3)

    def test_current_and_stored_ceilings_intersect_without_hidden_edge_counts(self):
        def hidden(query):
            return replace(self.observe(query), visibility=replace(self.fixture.visibility, location_ids=()))
        result = self.run_graph(observe_visibility=hidden)
        self.assertEqual(result.traversal.status, 'complete_empty')
        self.assertEqual(result.traversal.steps, ())
        self.assertEqual(result.traversal.limit_reasons, ())
        # Broader current authority cannot expand a deliberately narrowed catalog ceiling.
        visibility = replace(self.fixture.visibility, location_ids=())
        self.receipt = self.fixture.publish(generation=2, previous=self.receipt.receipt_sha256, visibility=visibility)
        self.assertEqual(self.run_graph().traversal.steps, ())

    def test_revoked_authority_changed_visibility_and_catalog_head_deny_release(self):
        def revoked(query):
            result = self.observe(query)
            return replace(result, allowed=self.calls < 3)
        self.refused(lambda:self.run_graph(observe_visibility=revoked))
        self.calls = 0
        def changed(query):
            result = self.observe(query)
            return replace(result, visibility=replace(result.visibility, location_ids=())) if self.calls > 1 else result
        self.refused(lambda:self.run_graph(observe_visibility=changed))
        self.calls = 0
        def revoke_head(query):
            result = self.observe(query)
            if self.calls == 1:
                self.fixture.catalog.revoke(**self.fixture.context(self.receipt.receipt_sha256))
            return result
        self.refused(lambda:self.run_graph(observe_visibility=revoke_head))

    def test_closed_context_fixed_errors_and_missing_ports(self):
        for changes in (dict(enabled=False), dict(observe_visibility=None), dict(observe_catalog=None),
                dict(expected_head_sha256='0'*64), dict(expected_selection_sha256='0'*64),
                dict(access_revision=True), dict(principal=object.__new__(type(self.fixture.principal)))):
            self.refused(lambda:self.run_graph(**changes))
        def broken(query): raise RuntimeError('PRIVATE_DIAGNOSTICS')
        self.refused(lambda:self.run_graph(observe_visibility=broken))
        def forged(query): return object.__new__(service.CurrentVisibility)
        self.refused(lambda:self.run_graph(observe_visibility=forged))
        self.assertEqual(self.run_graph().traversal.status, 'complete')


if __name__ == '__main__': unittest.main()

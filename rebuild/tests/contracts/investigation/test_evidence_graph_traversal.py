"""Benign supplied relation metadata + explicit synthetic access snapshots only."""
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
import unittest
from unittest.mock import patch
from uuid import UUID

from infra.investigation import evidence_graph_traversal as graph
from packages.contracts.evidence.models import Artifact, Association, Location, Provenance
from packages.contracts.investigation import evidence_relations as relations

CASE = UUID(int=1)


def digest(value): return hashlib.sha256(value.encode('ascii')).hexdigest()


class TraversalTests(unittest.TestCase):
    def setUp(self):
        self.artifacts, self.associations, self.locations = [], [], []
        for ordinal in range(4):
            sha = digest('synthetic-original-' + str(ordinal))
            artifact = Artifact(id=UUID(int=100+ordinal), sha256=sha, bytes=64, path='blobs/'+sha)
            association = Association(id=UUID(int=200+ordinal), case_id=CASE, artifact_id=artifact.id,
                source_id=UUID(int=500+ordinal), original_name='node'+str(ordinal)+'.txt', media_type='text/plain',
                imported_at=datetime(2026, 12, 8, tzinfo=timezone.utc),
                provenance=Provenance(source_system='synthetic', source_entity='graph-fixture',
                    source_id='origin-'+str(ordinal), migration_version='v1'))
            location = Location(id=UUID(int=300+ordinal), association_id=association.id, sha256=sha,
                kind='bytes', start=0, end=8)
            self.artifacts.append(artifact); self.associations.append(association); self.locations.append(location)
        self.selected = self.selection()
        self.visibility = graph.Visibility(True, tuple(str(item.id) for item in self.artifacts),
            tuple(str(item.id) for item in self.associations), tuple(str(item.id) for item in self.locations))
        self.context = self.context_for(self.visibility)
        self.observations = 0; self.time = 100

    def selection(self, *, locations=None, revision=1):
        return relations.declare_relation_selection(CASE, revision=revision, artifacts=tuple(self.artifacts),
            associations=tuple(self.associations), locations=tuple(self.locations) if locations is None else locations)

    def context_for(self, visibility, selected=None):
        return graph.TraversalContext(str(CASE), (selected or self.selected).identity,
            digest('independent-grant'), visibility.identity, 1, 1000)

    def node(self, ordinal, kind='association'):
        values = {'association': self.associations, 'artifact': self.artifacts, 'location': self.locations}
        return relations.RelationEndpoint(kind, CASE if kind == 'case' else values[kind][ordinal].id)

    def edge(self, number, left=0, right=1, **changes):
        values = dict(declaration_id=UUID(int=1000+number), revision=7,
            source_receipt_sha256=digest('source-'+str(number)), mode='declared', predicate='references',
            subject=self.node(left), object=self.node(right), location_ids=(self.locations[0].id,))
        values.update(changes)
        if values['mode'] in ('extracted', 'inferred'): values.setdefault('method_sha256', digest('method-'+str(number)))
        return relations.RelationDeclaration(**values)

    def observe(self, requested):
        self.observations += 1
        self.assertEqual(requested, self.context)
        return graph.AccessObservation(self.context, self.visibility, True, 2000)

    def run_graph(self, declarations=(), **changes):
        values = dict(context=self.context, start=self.node(0), direction='outgoing', modes=('declared',),
            radius=4, node_limit=64, edge_limit=64, observe_access=self.observe, now_ms=lambda:self.time)
        selection = changes.pop('selection', self.selected)
        values.update(changes)
        return graph.traverse_evidence_graph(selection, declarations, **values)

    def refuse(self, action):
        with self.assertRaises(graph.GraphTraversalError) as caught: action()
        self.assertEqual(str(caught.exception), 'Supplied graph traversal unavailable.')
        self.assertIsNone(caught.exception.__context__); self.assertIsNone(caught.exception.__cause__)

    def test_directional_branch_cycle_replay_and_exact_edge_citation_binding(self):
        rows = (self.edge(1), self.edge(2, 0, 2), self.edge(3, 1, 0), self.edge(4, 1, 3), self.edge(5, 2, 3))
        with patch.object(relations, 'project_evidence_relations', wraps=relations.project_evidence_relations) as project:
            result = self.run_graph(rows)
        self.assertEqual(project.call_count, 1)
        self.assertIsNot(project.call_args.args[0], self.selected)
        self.assertEqual((result.status, len(result.visits), len(result.steps)), ('complete', 4, 5))
        self.assertEqual(tuple(visit.depth for visit in result.visits), (0, 1, 1, 2))
        self.assertEqual(result.metadata_json, self.run_graph(tuple(reversed(rows))).metadata_json)
        edge = result.steps[0].edge
        self.assertEqual((edge.revision, edge.source_receipt_sha256), (7, rows[0].source_receipt_sha256))
        self.assertEqual((edge.truth, edge.support_state, edge.state), ('unknown', 'unknown', 'metadata_linked_unverified'))
        bound = relations.project_evidence_relations(self.selected, expected_case_id=CASE,
            expected_selection_sha256=self.selected.identity, declarations=(rows[0],)).relations[0].locations[0]
        self.assertEqual(edge.citations[0].metadata_sha256, hashlib.sha256(bound.metadata_json.encode('ascii')).hexdigest())
        self.assertEqual((edge.citations[0].location_id, edge.citations[0].association_id, edge.citations[0].artifact_id),
            (str(self.locations[0].id), str(self.associations[0].id), str(self.artifacts[0].id)))
        incoming = self.run_graph(rows, start=self.node(3), direction='incoming')
        self.assertEqual((len(incoming.visits), len(incoming.steps)), (4, 5))
        self.assertEqual(incoming.steps[0].from_node.identity, str(self.associations[3].id))
        self.assertEqual(incoming.steps[0].edge.object.identity, str(self.associations[3].id))
        self.assertNotIn(b'node0.txt', result.metadata_json)
        self.assertNotIn(b'origin-0', result.metadata_json)

    def test_self_loop_parallel_edges_and_cycle_have_finite_exact_limits(self):
        rows = (self.edge(1, 0, 0), self.edge(2), self.edge(3, 1, 0), self.edge(4))
        result = self.run_graph(rows, node_limit=2, edge_limit=4)
        self.assertEqual((result.status, len(result.visits), len(result.steps)), ('complete', 2, 4))
        capped = self.run_graph(rows, node_limit=2, edge_limit=3)
        self.assertEqual((capped.status, len(capped.steps)), ('incomplete', 3))
        self.assertIn('edge_limit', capped.limit_reasons)

    def test_radius_node_edge_caps_and_empty_are_distinct(self):
        self.assertEqual(self.run_graph().status, 'complete_empty')
        rows = (self.edge(1), self.edge(2, 0, 2))
        for changes, reason in ((dict(radius=0), 'radius_limit'), (dict(node_limit=1), 'node_limit'),
                (dict(edge_limit=1), 'edge_limit')):
            with self.subTest(reason=reason):
                result = self.run_graph(rows, **changes)
                self.assertEqual(result.status, 'incomplete')
                self.assertIn(reason, result.limit_reasons)
        self.assertEqual(self.run_graph(rows, radius=1, node_limit=3, edge_limit=2).status, 'complete')

    def test_hidden_endpoint_edges_do_not_change_bytes_counts_or_limit_state(self):
        self.visibility = replace(self.visibility, association_ids=(str(self.associations[0].id),))
        self.context = self.context_for(self.visibility)
        baseline = self.run_graph(radius=0, node_limit=1, edge_limit=1)
        hidden = self.run_graph((self.edge(1), self.edge(2, 0, 2)), radius=0, node_limit=1, edge_limit=1)
        self.assertEqual(hidden.metadata_json, baseline.metadata_json)
        self.assertEqual(hidden.status, 'complete_empty')
        self.assertNotIn(str(self.associations[1].id).encode(), hidden.metadata_json)
        self.assertNotIn(str(UUID(int=1001)).encode(), hidden.metadata_json)

    def test_every_citation_and_its_association_and_artifact_must_be_explicitly_visible(self):
        rows = (self.edge(1, location_ids=(self.locations[0].id, self.locations[2].id)),)
        full = self.visibility
        for denied in ('location_ids', 'association_ids', 'artifact_ids'):
            ids = getattr(full, denied)
            self.visibility = replace(full, **{denied: ids[:2]+ids[3:]})
            self.context = self.context_for(self.visibility)
            baseline, observed = self.run_graph(), self.run_graph(rows)
            self.assertEqual(observed.metadata_json, baseline.metadata_json)
            self.assertFalse(observed.steps)
            self.assertNotIn(str(self.locations[2].id).encode(), observed.metadata_json)

    def test_case_artifact_association_and_location_scope_are_not_inferred(self):
        rows = (self.edge(1, subject=self.node(0, 'case'), object=self.node(0, 'artifact')),)
        self.visibility = graph.Visibility(True, (), (), ())
        self.context = self.context_for(self.visibility)
        self.assertEqual(self.run_graph(rows, start=self.node(0, 'case')).status, 'complete_empty')
        self.refuse(lambda:self.run_graph(rows, start=self.node(0, 'artifact')))
        self.visibility = graph.Visibility(False, tuple(str(row.id) for row in self.artifacts), (),
            tuple(str(row.id) for row in self.locations))
        self.context = self.context_for(self.visibility)
        self.refuse(lambda:self.run_graph(start=self.node(0, 'case')))
        self.refuse(lambda:self.run_graph(start=self.node(0, 'location')))
        self.assertEqual(self.run_graph(start=self.node(0, 'artifact')).status, 'complete_empty')
        # Wrong identity namespace cannot borrow an association's permission.
        self.refuse(lambda:self.run_graph(start=relations.RelationEndpoint('artifact', self.associations[0].id)))

    def test_unknown_unresolved_unsupported_missing_and_unselected_modes_excluded(self):
        baseline = self.run_graph()
        excluded = (self.edge(1, mode='unknown'), self.edge(2, predicate='unsupported'),
            self.edge(3, support_state='unsupported'), self.edge(4, location_ids=()),
            self.edge(5, location_ids=(UUID(int=9000),)),
            self.edge(6, object=relations.RelationEndpoint('association', UUID(int=9001))),
            self.edge(7, object=relations.RelationEndpoint('unknown', None)), self.edge(8, mode='inferred'))
        observed = self.run_graph(excluded)
        self.assertEqual(observed.metadata_json, baseline.metadata_json)
        self.assertNotIn(b'9000', observed.metadata_json)
        self.assertNotIn(b'9001', observed.metadata_json)

    def test_explicit_declared_extracted_inferred_policy_preserves_assertion_labels(self):
        rows = (self.edge(1), self.edge(2, mode='extracted', predicate='contains'),
            self.edge(3, mode='inferred', predicate='causes'), self.edge(4, mode='inferred', predicate='same_identity'))
        for mode, count in (('declared', 1), ('extracted', 1), ('inferred', 2)):
            result = self.run_graph(rows, modes=(mode,))
            self.assertEqual(len(result.steps), count)
            self.assertTrue(all(step.edge.mode == mode and step.edge.truth == 'unknown' for step in result.steps))
            if mode != 'declared': self.assertTrue(all(step.edge.method_sha256 for step in result.steps))
            self.assertEqual(json.loads(result.metadata_json)['causal_inference'], 'not_performed')
        together = self.run_graph(rows, modes=('inferred', 'declared', 'extracted'))
        replay = self.run_graph(rows, modes=('declared', 'extracted', 'inferred'))
        self.assertEqual(together.metadata_json, replay.metadata_json)

    def test_grant_loss_mid_operation_and_immediately_before_release_refuse(self):
        rows = (self.edge(1),)
        for stop_at in (2, 3, 4, 5):
            self.observations = 0
            def observer(context):
                result = self.observe(context)
                return replace(result, granted=False) if self.observations == stop_at else result
            with self.subTest(stop_at=stop_at): self.refuse(lambda:self.run_graph(rows, observe_access=observer))
            self.assertEqual(self.observations, stop_at)

    def test_changed_grant_selection_revision_endpoint_or_citation_snapshot_refuses(self):
        for change in ('grant', 'selection', 'revision', 'endpoint', 'citation', 'expiry'):
            self.observations = 0
            def observer(context):
                result = self.observe(context)
                if self.observations < 4: return result
                if change == 'grant': return replace(result, context=replace(context, grant_sha256=digest('different')))
                if change == 'selection': return replace(result, context=replace(context, selection_sha256=digest('new-selection')))
                if change == 'revision': return replace(result, context=replace(context, access_revision=2))
                if change == 'endpoint': return replace(result, visibility=replace(self.visibility, association_ids=self.visibility.association_ids[:1]))
                if change == 'citation': return replace(result, visibility=replace(self.visibility, location_ids=()))
                return replace(result, expires_ms=3000)  # Even an expiry extension is a changed snapshot.
            with self.subTest(change=change): self.refuse(lambda:self.run_graph((self.edge(1),), observe_access=observer))

    def test_removed_location_or_endpoint_with_new_pins_never_reuses_old_graph(self):
        rows = (self.edge(1),)
        self.assertTrue(self.run_graph(rows).steps)
        changed = self.selection(locations=tuple(self.locations[1:]), revision=2)
        self.observations = 0
        self.refuse(lambda:self.run_graph(rows, selection=changed))
        self.assertEqual(self.observations, 0)
        self.visibility = replace(self.visibility, location_ids=tuple(str(row.id) for row in self.locations[1:]))
        self.context = self.context_for(self.visibility, changed)
        self.assertEqual(self.run_graph(rows, selection=changed).status, 'complete_empty')
        self.visibility = replace(self.visibility, association_ids=(str(self.associations[0].id),))
        self.context = self.context_for(self.visibility, changed)
        self.assertEqual(self.run_graph(rows, selection=changed).status, 'complete_empty')

    def test_time_callback_error_and_callback_duration_fail_fixed_detached(self):
        def fail(*args): raise RuntimeError('PRIVATE callback diagnostics')
        self.refuse(lambda:self.run_graph(observe_access=fail))
        self.refuse(lambda:self.run_graph(now_ms=fail))
        self.refuse(lambda:self.run_graph(now_ms=lambda:True))
        self.refuse(lambda:self.run_graph(now_ms=lambda:-1))
        def delayed(context):
            result = self.observe(context); self.time = 1000
            return result
        self.refuse(lambda:self.run_graph(observe_access=delayed))
        self.time = 100
        ticks = iter((100, 99))
        self.refuse(lambda:self.run_graph(now_ms=lambda:next(ticks)))

    def test_callback_request_mutation_cannot_change_expected_context(self):
        def observer(requested):
            object.__setattr__(requested, 'grant_sha256', digest('mutated-detached-request'))
            return graph.AccessObservation(self.context, self.visibility, True, 2000)
        self.assertEqual(self.run_graph((self.edge(1),), observe_access=observer).status, 'complete')
        self.assertEqual(self.context.grant_sha256, digest('independent-grant'))

    def test_forged_input_shapes_hooks_and_uninitialized_observations_refuse(self):
        hooks = []
        class Hostile(str):
            def __eq__(self, other): hooks.append('eq'); raise AssertionError()
            def __hash__(self): hooks.append('hash'); raise AssertionError()
            def __deepcopy__(self, memo): hooks.append('copy'); raise AssertionError()
        self.refuse(lambda:self.run_graph(context=replace(self.context, grant_sha256=Hostile('a'*64))))
        self.refuse(lambda:self.run_graph(modes=(Hostile('declared'),)))
        for model in (graph.TraversalContext, graph.Visibility, graph.AccessObservation):
            malformed = object.__new__(model)
            if model is graph.TraversalContext: self.refuse(lambda:self.run_graph(context=malformed))
            else:
                def observer(requested):
                    return malformed if model is graph.AccessObservation else graph.AccessObservation(self.context, malformed, True, 2000)
                self.refuse(lambda:self.run_graph(observe_access=observer))
        self.assertFalse(hooks)

    def test_projected_graph_forgery_and_closed_argument_or_output_bounds(self):
        projected = relations.project_evidence_relations(self.selected, expected_case_id=CASE,
            expected_selection_sha256=self.selected.identity, declarations=(self.edge(1),))
        self.refuse(lambda:self.run_graph(projected.relations))
        self.refuse(lambda:self.run_graph(selection=projected))
        for changes in (dict(radius=True), dict(radius=5), dict(node_limit=0), dict(edge_limit=65),
                dict(direction='both'), dict(modes=()), dict(modes=('unknown',)), dict(modes=('declared', 'declared'))):
            with self.subTest(changes=changes): self.refuse(lambda:self.run_graph(**changes))
        self.observations = 0
        oversized = relations.RelationSelection(str(CASE), 1, b'x'*65537)
        with patch.object(relations, 'project_evidence_relations', side_effect=AssertionError('not admitted')) as project:
            self.refuse(lambda:self.run_graph(selection=oversized))
            project.assert_not_called()
        self.assertEqual(self.observations, 0)
        with patch.object(graph, 'MAX_REPORT_BYTES', 1): self.refuse(lambda:self.run_graph((self.edge(1),)))


if __name__ == '__main__': unittest.main()

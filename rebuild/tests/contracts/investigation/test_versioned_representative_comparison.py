"""Invented protocol observations only; no PostgreSQL parser/runtime emulator."""
import ast
from dataclasses import FrozenInstanceError, replace
import hashlib
from itertools import count
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from infra.investigation import document_retrieval_comparison as comparison
from infra.investigation import exact_retrieval_baseline as baseline
from infra.investigation import postgres_full_text as postgres
from infra.investigation import representative_retrieval_fixture as fixture
from infra.investigation import versioned_full_text_index as index
from infra.investigation import versioned_representative_comparison as evaluation
from tests.contracts.investigation.test_representative_retrieval_fixture import FakePort, PORT_OBSERVATIONS


class EvaluationTests(unittest.TestCase):
    def setUp(self):
        self.supplied = fixture.build_fixture()
        self.scope = index.declare_scope(self.supplied.corpus, expected_corpus_sha256=evaluation.CORPUS)
        self.sql = FakePort(self.supplied)
        self.clock, self.calls = [1000], []
        self.ids = {row.key: postgres.document_identity(self.supplied.corpus, row.association_id) for row in fixture.DOCUMENTS}

    def search(self, scope, literal, *, expected_generation, current_authority, now_ms):
        self.calls.append((scope, literal, expected_generation))
        self.assertEqual(scope, self.scope)
        self.assertIs(current_authority(scope), True)
        self.assertLess(now_ms(), 50000)
        ids = sorted(self.ids[key] for key in PORT_OBSERVATIONS[literal])
        identity = hashlib.sha256(json.dumps([postgres.PROFILE, 'versioned-query-v1', scope.corpus_sha256, literal],
            sort_keys=True, ensure_ascii=True, separators=(',', ':')).encode('ascii')).hexdigest()
        return index.IndexedResult(expected_generation, scope.corpus_sha256, identity,
            'no_terms' if literal == '!!!' else 'ranked' if ids else 'no_matches', literal != '!!!', 8,
            None if literal == '!!!' else len(ids), tuple(postgres.RankedDocument(document, position, 100000)
                for position, document in enumerate(ids, 1)))

    def run_evaluation(self, **kwargs):
        ports = dict(expected_corpus_sha256=evaluation.CORPUS, expected_query_set_sha256=evaluation.QUERIES,
            expected_gold_sha256=evaluation.GOLD, generation=1, expires_ms=50000,
            current_authority=lambda observed: observed == self.scope, now_ms=lambda: self.clock[0],
            tick_ns=lambda: next(ticks))
        ticks = count(0, 10)
        search = kwargs.pop('search', self.search)
        ports.update(kwargs)
        return evaluation.evaluate_representative(self.sql, search, **ports)

    def by_fixture(self, report):
        rows = {row.query_identity: row for row in report.persisted}
        return {query.fixture_id: rows[baseline.query_fixture_identity(self.supplied.queries, query.fixture_id)]
            for query in self.supplied.queries.queries}

    def test_fixed_three_way_cohort_costs_and_gold_blinding(self):
        report = self.run_evaluation()
        self.assertEqual((len(report.persisted), report.jointly_assessed, report.unassessed), (16, 13, 3))
        self.assertEqual(report.aggregate.exact, report.stateless_and_exact.aggregate.exact)
        self.assertEqual(report.aggregate.stateless, report.stateless_and_exact.aggregate.postgres)
        self.assertEqual(report.aggregate.persisted, report.aggregate.stateless)
        self.assertEqual([cost.phase for cost in report.costs], ['initial_generation_lease_guard',
            'stateless_plus_exact_comparison', 'persisted_query_evaluation', 'final_generation_lease_guard'])
        self.assertTrue(all(cost.elapsed_ns == 10 for cost in report.costs))
        self.assertEqual(len(self.calls), 16)  # 14 admitted literals + two generation guards.
        self.assertEqual(len(self.sql.calls), 14)
        self.assertTrue(all(call[0] == self.scope and call[2] == 1 for call in self.calls))
        self.assertTrue(all(result.closes == 1 for result in self.sql.results))
        with self.assertRaises(FrozenInstanceError): report.generation = 2

    def test_shared_membership_decoys_and_distinct_unknown_empty_states(self):
        report = self.run_evaluation(); rows = self.by_fixture(report)
        self.assertEqual(rows['q03-auth-phrase'].scores.persisted.extra, 1)
        self.assertEqual(rows['q04-case-variant'].scores.exact.missing, 2)
        self.assertEqual(rows['q13-absent-id'].candidates.documents, ())
        self.assertIsNotNone(rows['q13-absent-id'].scores)
        self.assertEqual(rows['q14-no-terms'].candidates.status, 'no_terms')
        self.assertIsNone(rows['q14-no-terms'].candidates.documents)
        for key in ('q14-no-terms', 'q15-empty', 'q16-overlong'):
            self.assertIsNone(rows[key].scores)
        for key in ('q15-empty', 'q16-overlong'):
            self.assertEqual(rows[key].candidates.status, 'unsupported')
            self.assertIsNone(rows[key].same_postgres_outcome)
        self.assertIn(self.ids['auth'], rows['q01-event-id'].candidates.documents)
        self.assertIn(self.ids['auth'], rows['q02-host-id'].candidates.documents)
        self.assertIn(self.ids['auth'], rows['q03-auth-phrase'].candidates.documents)

    def test_changed_persisted_observation_is_scored_without_inheriting_baseline(self):
        def changed(scope, literal, **ports):
            result = self.search(scope, literal, **ports)
            if literal == 'blocked':
                result = replace(result, documents=(postgres.RankedDocument(self.ids['dns'], 1, 100000),), match_count=1)
            return result
        row = self.by_fixture(self.run_evaluation(search=changed))['q06-ambiguous-token']
        self.assertFalse(row.same_postgres_outcome)
        self.assertEqual((row.scores.stateless.extra, row.scores.persisted.extra), (1, 0))

    def test_missing_or_malformed_persisted_results_remain_unresolved(self):
        for failure in ('exception', 'partial', 'wrong_generation', 'foreign_document'):
            def missing(scope, literal, **ports):
                result = self.search(scope, literal, **ports)
                if literal != 'EVT-0042': return result
                if failure == 'exception': raise RuntimeError('private diagnostic')
                if failure == 'partial': return object.__new__(index.IndexedResult)
                if failure == 'wrong_generation': return replace(result, generation=2)
                return replace(result, documents=(postgres.RankedDocument('0'*64, 1, 1),), match_count=1)
            with self.subTest(failure=failure):
                report = self.run_evaluation(search=missing)
                row = self.by_fixture(report)['q01-event-id']
                self.assertEqual(row.candidates.status, 'unresolved')
                self.assertIsNone(row.candidates.documents)
                self.assertIsNone(row.scores); self.assertIsNone(row.same_postgres_outcome)
                self.assertEqual(report.jointly_assessed, 12)
                self.assertNotIn('private diagnostic', report.canonical_json())

    def test_exact_unknown_is_retained_and_removed_from_same_three_way_cohort(self):
        original = comparison.exact.search
        def unknown(snapshot, literal, **kwargs):
            if literal == 'EVT-0042': raise RuntimeError('private exact error')
            return original(snapshot, literal, **kwargs)
        with patch.object(comparison.exact, 'search', side_effect=unknown): report = self.run_evaluation()
        row = self.by_fixture(report)['q01-event-id']
        self.assertIsNone(row.scores)
        exact_row = next(value for value in report.stateless_and_exact.queries if value.query_identity == row.query_identity)
        self.assertEqual(exact_row.exact.status, 'unresolved')
        self.assertIsNone(exact_row.exact.documents)
        self.assertEqual(report.jointly_assessed, 12)

    def test_stale_expected_pins_refused_before_any_ports(self):
        for name in ('expected_corpus_sha256', 'expected_query_set_sha256', 'expected_gold_sha256'):
            with self.subTest(name=name), self.assertRaises(evaluation.EvaluationError) as caught:
                self.run_evaluation(**{name: '0'*64})
            self.assertIsNone(caught.exception.__context__); self.assertIsNone(caught.exception.__cause__)
        self.assertFalse(self.calls); self.assertFalse(self.sql.calls)

    def test_revocation_expiry_and_failed_guard_never_release_metadata(self):
        for mode in ('revoked', 'expired', 'stale_guard'):
            granted = [True]
            def search(scope, literal, **ports):
                result = self.search(scope, literal, **ports)
                if mode == 'stale_guard': return replace(result, generation=2)
                if literal == 'EVT-0042':
                    if mode == 'revoked': granted[0] = False
                    else: self.clock[0] = 50000
                return result
            self.clock[0] = 1000
            with self.subTest(mode=mode), self.assertRaises(evaluation.EvaluationError) as caught:
                self.run_evaluation(search=search, current_authority=lambda scope: granted[0])
            self.assertIsNone(caught.exception.__context__); self.assertIsNone(caught.exception.__cause__)

    def test_callback_and_clock_failures_fixed_detached(self):
        def fail(*args): raise RuntimeError('sensitive diagnostics')
        for key, value in (('current_authority', fail), ('now_ms', fail), ('tick_ns', fail),
                ('tick_ns', lambda: True), ('now_ms', lambda: True), ('generation', True)):
            with self.subTest(key=key), self.assertRaises(evaluation.EvaluationError) as caught:
                self.run_evaluation(**{key: value})
            self.assertIsNone(caught.exception.__context__); self.assertIsNone(caught.exception.__cause__)
            self.assertNotIn('sensitive', str(caught.exception))

    def test_forged_scalar_hooks_not_called_and_payloads_not_serialized(self):
        hooks = []
        class Forged(str):
            def __hash__(self): hooks.append('hash'); raise AssertionError()
            def __eq__(self, other): hooks.append('eq'); raise AssertionError()
            def __deepcopy__(self, memo): hooks.append('copy'); raise AssertionError()
        def forged(scope, literal, **ports):
            result = self.search(scope, literal, **ports)
            return replace(result, status=Forged('ranked')) if literal == 'EVT-0042' else result
        row = self.by_fixture(self.run_evaluation(search=forged))['q01-event-id']
        self.assertEqual(row.candidates.status, 'unresolved')
        self.assertFalse(hooks)

    def test_opt_in_disabled_before_borrowed_port_operations(self):
        from tests.integration.operations.versioned_representative_profile import exercise_versioned_representative_profile
        class Unopened:
            def __getattribute__(self, name): raise AssertionError('borrowed port touched')
        with self.assertRaises(evaluation.EvaluationError) as caught:
            exercise_versioned_representative_profile(Unopened(), Unopened(), None, apply_policy=lambda port: True,
                current_authority=lambda scope: True, now_ms=lambda: 1000, tick_ns=lambda: 0)
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)

    def test_metadata_projection_and_reordering_are_bounded(self):
        report = self.run_evaluation(); wire = report.canonical_json()
        self.assertLess(len(wire.encode('ascii')), evaluation.MAX_REPORT_BYTES)
        for value in (fixture.CASE_ID, 'EVT-0042', 'svc_backup', 'powershell.exe', '認証失敗'):
            self.assertNotIn(value, wire)
        reversed_fixture = replace(self.supplied, queries=replace(self.supplied.queries, queries=tuple(reversed(self.supplied.queries.queries))))
        with patch.object(fixture, 'build_fixture', return_value=reversed_fixture): second = self.run_evaluation()
        self.assertEqual(wire, second.canonical_json())
        self.assertFalse(report.quality_claim)

    def test_opt_in_profile_structure_has_two_actual_backend_checks_no_acquisition(self):
        path = Path(__file__).resolve().parents[2] / 'integration/operations/versioned_representative_profile.py'
        source = path.read_text(encoding='utf-8'); tree = ast.parse(source)
        self.assertIn("first['pid'] != second['pid']", source)
        self.assertIn('connection is not stateless_connection', source)
        self.assertIn('enabled is True', source)
        self.assertIn('expected_generation=0', source)
        self.assertIn('SET TRANSACTION READ ONLY', source)
        self.assertIn('handle.close()', source)
        self.assertNotIn('create_engine', source); self.assertNotIn('from_env', source)
        self.assertFalse(any(isinstance(node, ast.Import) and any(alias.name in {'subprocess', 'socket'}
            for alias in node.names) for node in ast.walk(tree)))


if __name__ == '__main__': unittest.main()

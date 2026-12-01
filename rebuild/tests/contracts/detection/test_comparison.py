"""Supplied synthetic observations only; no rule/backend execution."""
from dataclasses import FrozenInstanceError, replace
import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
try:
    from packages.contracts.detection import comparison as c
    from packages.contracts.detection import metrics as m
finally:
    sys.path.pop(0)


def dataset():
    return m.Dataset('dataset-1', 'held_out',
        tuple(m.Event.from_features(key, {'message': 'synthetic'}) for key in ('p1', 'p2', 'n1', 'n2', 'u')),
        tuple(m.Label(key, value) for key, value in (
            ('p1', 'positive'), ('p2', 'positive'), ('n1', 'negative'), ('n2', 'negative'), ('u', 'unknown'))))


SCOPE = c.Scope('mapping-1', 'supplied-evaluator-1', 'synthetic-backend-1')


def inputs():
    data = dataset()
    baseline = c.ComparisonInput(data, tuple(m.Observation(key, prediction) for key, prediction in (
        ('p1', True), ('p2', False), ('n1', True), ('n2', False), ('u', False))), 'rule-revision-1', SCOPE)
    candidate = c.ComparisonInput(data, (m.Observation('p1', True), m.Observation('p2', True),
        m.Observation('n1', False), m.Observation('u', None, supported=False)), 'rule-revision-2', SCOPE)
    return baseline, candidate


class ComparisonProof(unittest.TestCase):
    def test_distinct_revisions_partial_coverage_acceptance(self):
        baseline, candidate = inputs()
        result = c.compare(baseline, candidate)
        self.assertEqual(result.baseline.identity.rule_version, 'rule-revision-1')
        self.assertEqual(result.candidate.identity.rule_version, 'rule-revision-2')
        self.assertEqual(result.baseline.identity.dataset_fingerprint, result.candidate.identity.dataset_fingerprint)
        # Hand counted baseline1/1/1/1; candidate2/0/1/0 with n2 missing.
        self.assertEqual([getattr(result.metrics, x).delta for x in ('tp', 'fp', 'tn', 'fn')], [1, -1, 0, -1])
        self.assertEqual(result.metrics.precision, c.Difference(.5, 1))
        self.assertEqual(result.metrics.precision.delta, .5)
        self.assertEqual(result.metrics.recall.delta, .5)
        self.assertEqual(result.metrics.fpr.delta, -.5)
        self.assertEqual(result.coverage.evaluated, c.Difference(4, 3))
        self.assertEqual(result.coverage.incomplete, c.Difference(0, 2))
        self.assertEqual(result.coverage.unsupported, c.Difference(0, 1))
        self.assertEqual(result.coverage.missing_observations, c.Difference(0, 1))
        self.assertEqual(result.coverage.unknown_labels, c.Difference(1, 1))
        self.assertAlmostEqual(result.coverage.evaluated_fraction.delta, -.2)
        self.assertEqual(result.coverage.evaluated_known_fraction.delta, -.25)
        self.assertFalse(result.same_evaluable_population)
        self.assertEqual(result.common_evaluable_count, 3)
        # The existing strict identity gate must still reject the two revisions.
        with self.assertRaisesRegex(m.MetricsError, '^incompatible_comparison_identity$'):
            m.require_equivalent(result.baseline.evaluation, result.candidate.evaluation)

    def test_mapping_evaluator_backend_scope_mismatch_each_refuses(self):
        baseline, candidate = inputs()
        for field in ('mapping_version', 'evaluator_version', 'backend_version'):
            with self.subTest(field=field):
                other = replace(candidate, scope=replace(SCOPE, **{field: 'different'}))
                with self.assertRaisesRegex(c.ComparisonError, '^comparison_scope_mismatch$'):
                    c.compare(baseline, other)

    def test_dataset_pinning_includes_version_content_labels_and_split(self):
        baseline, candidate = inputs()
        data = candidate.dataset
        changes = [replace(data, version='dataset-2'), replace(data, split='tuning'),
            replace(data, labels=(m.Label('p1', 'negative'),) + data.labels[1:]),
            replace(data, events=(m.Event.from_features('p1', {'message': 'different'}),) + data.events[1:])]
        for changed in changes:
            with self.subTest(fingerprint=changed.fingerprint):
                with self.assertRaisesRegex(c.ComparisonError, '^comparison_dataset_mismatch$'):
                    c.compare(baseline, replace(candidate, dataset=changed))

    def test_unmeasurable_values_remain_none_with_both_operands_visible(self):
        baseline, candidate = inputs()
        missing = replace(baseline, observations=())
        result = c.compare(missing, candidate)
        self.assertIsNone(result.metrics.precision.baseline)
        self.assertEqual(result.metrics.precision.candidate, 1)
        self.assertIsNone(result.metrics.precision.delta)
        self.assertIsNone(result.metrics.recall.delta)
        self.assertIsNone(result.metrics.fpr.delta)
        self.assertEqual(result.coverage.evaluated.baseline, 0)
        empty = m.Dataset('empty-1', 'held_out', ())
        result = c.compare(replace(baseline, dataset=empty, observations=()),
                           replace(candidate, dataset=empty, observations=()))
        self.assertIsNone(result.coverage.evaluated_fraction.delta)
        self.assertIsNone(result.coverage.known_label_fraction.delta)
        self.assertEqual(result.common_evaluable_count, 0)
        self.assertTrue(result.same_evaluable_population)  # Equal empty sets, not evidence of coverage.
        self.assertEqual(result.coverage.total.baseline, 0)

    def test_cache_distinguishes_changed_observations_even_if_context_and_scores_equal(self):
        baseline, _ = inputs()
        alternate = replace(baseline, observations=(m.Observation('p1', False), m.Observation('p2', True),
            m.Observation('n1', False), m.Observation('n2', True), m.Observation('u', False)))
        result = c.compare(baseline, alternate)
        self.assertEqual(result.baseline.evaluation, result.candidate.evaluation)
        self.assertEqual(result.baseline.identity.digest, result.candidate.identity.digest)
        self.assertNotEqual(result.baseline.cache_key, result.candidate.cache_key)
        self.assertTrue(result.same_evaluable_population)
        changed_status = replace(baseline, observations=baseline.observations[:-1] + (m.Observation('u', False, supported=False),))
        status_result = c.compare(baseline, changed_status)
        self.assertNotEqual(status_result.baseline.cache_key, status_result.candidate.cache_key)

    def test_keys_include_revisions_scope_and_roles_without_changing_metric_identity(self):
        baseline, candidate = inputs()
        result = c.compare(baseline, candidate)
        changed_rule = c.compare(baseline, replace(candidate, rule_version='rule-revision-3'))
        self.assertNotEqual(result.cache_key, changed_rule.cache_key)
        self.assertNotEqual(result.cache_key, c.compare(candidate, baseline).cache_key)
        for field in ('mapping_version', 'evaluator_version', 'backend_version'):
            scope = replace(SCOPE, **{field: 'scope-v2'})
            changed = c.compare(replace(baseline, scope=scope), replace(candidate, scope=scope))
            self.assertNotEqual(result.baseline.cache_key, changed.baseline.cache_key)
            self.assertNotEqual(result.cache_key, changed.cache_key)
        self.assertEqual(c.compare(candidate, baseline).metrics.fp.delta, -result.metrics.fp.delta)

    def test_reordering_is_deterministic_and_output_is_frozen(self):
        baseline, candidate = inputs()
        result = c.compare(baseline, candidate)
        reverse = lambda value: replace(value, observations=tuple(reversed(value.observations)),
            dataset=replace(value.dataset, events=tuple(reversed(value.dataset.events)), labels=tuple(reversed(value.dataset.labels))))
        other = c.compare(reverse(baseline), reverse(candidate))
        self.assertEqual(result, other)
        self.assertEqual(result.cache_key, other.cache_key)
        with self.assertRaises(FrozenInstanceError): result.common_evaluable_count = 100

    def test_same_counts_different_population_are_flagged(self):
        baseline, candidate = inputs()
        left = replace(baseline, observations=(m.Observation('p1', True), m.Observation('n1', False)))
        right = replace(candidate, observations=(m.Observation('p2', True), m.Observation('n2', False)))
        result = c.compare(left, right)
        self.assertEqual(result.coverage.evaluated.delta, 0)
        self.assertEqual(result.metrics.precision.delta, 0)
        self.assertFalse(result.same_evaluable_population)
        self.assertEqual(result.common_evaluable_count, 0)

    def test_invalid_observations_delegate_to_accepted_validation_no_partial_result(self):
        baseline, candidate = inputs()
        cases = [(baseline.observations + (baseline.observations[0],), 'duplicate_observation_identity'),
                 ((m.Observation('outside', True),), 'observation_event_missing'),
                 ((object(),), 'invalid_observations')]
        for observations, message in cases:
            with self.subTest(message=message):
                with self.assertRaisesRegex(m.MetricsError, '^' + message + '$'):
                    c.compare(baseline, replace(candidate, observations=observations))
        with self.assertRaisesRegex(c.ComparisonError, '^observations_must_be_tuple$'):
            replace(candidate, observations=[])
        with self.assertRaisesRegex(c.ComparisonError, '^invalid_comparison_input$'):
            c.compare(baseline, None)
        for value in ('', ' version', 'v\n', True):
            with self.assertRaises(c.ComparisonError): c.Scope(value, 'e', 'b')

    def test_identity_surrogates_reject_but_supplementary_scalars_work(self):
        scalar = '\U0001f680'
        pair = '\ud83d\ude80'
        # Actual collision motivating this boundary: unequal Python identities
        # have equal ASCII JSON. Reject surrogate spellings, not valid scalars.
        self.assertNotEqual(scalar, pair)
        self.assertEqual(json.dumps(scalar, ensure_ascii=True), json.dumps(pair, ensure_ascii=True))
        data = m.Dataset('dataset-' + scalar, 'held_out',
            (m.Event.from_features(scalar, {}),), (m.Label(scalar, 'positive'),))
        scope = c.Scope('mapping-' + scalar, 'evaluator-' + scalar, 'backend-' + scalar)
        left = c.ComparisonInput(data, (m.Observation(scalar, True),), 'rule-' + scalar, scope)
        result = c.compare(left, replace(left, rule_version='candidate-' + scalar))
        self.assertEqual(result.metrics.tp.baseline, 1)
        self.assertEqual(result.coverage.evaluated_fraction.candidate, 1)
        self.assertEqual(len(result.cache_key), 64)
        for spelling in (pair, '\ud83d', '\ude80'):
            with self.subTest(spelling=ascii(spelling)):
                for field in ('mapping_version', 'evaluator_version', 'backend_version'):
                    with self.assertRaisesRegex(c.ComparisonError, '^surrogate_identity$'):
                        replace(scope, **{field: 'version-' + spelling})
                with self.assertRaisesRegex(c.ComparisonError, '^surrogate_identity$'):
                    replace(left, rule_version='rule-' + spelling)
                with self.assertRaisesRegex(c.ComparisonError, '^surrogate_identity$'):
                    replace(left, dataset=replace(data, version='dataset-' + spelling))
                invalid_data = m.Dataset(data.version, 'held_out',
                    (m.Event.from_features(spelling, {}),), (m.Label(spelling, 'positive'),))
                with self.assertRaisesRegex(c.ComparisonError, '^surrogate_identity$'):
                    replace(left, dataset=invalid_data)
                with self.assertRaisesRegex(c.ComparisonError, '^surrogate_identity$'):
                    replace(left, observations=(m.Observation(spelling, True),))


if __name__ == '__main__':
    unittest.main()

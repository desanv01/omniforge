"""Supplied synthetic reference metadata only, no backend or rule execution."""
from dataclasses import FrozenInstanceError, replace
from hashlib import sha256
import json
import unittest

from packages.contracts.detection import result_observation as ro
from infra.detection import marker_coverage

PROVENANCE = ro.SyntheticProvenance('synthetic-fixture', 'v1', 'a' * 64)


def report(level='offline_match', outcome='observed', references=None, **changes):
    if references is None:
        roles = {'offline_match': 'offline_correlation_receipt', 'shadow_observation': 'marker_coverage_receipt',
                 'native_query_observation': 'native_query_receipt', 'actual_alert_evidence': 'alert_receipt',
                 'deployed_rule_evidence': 'deployment_receipt'}
        references = () if level == 'unknown' else (ro.Reference(roles[level], 'b' * 64, 'c' * 64),)
    args = dict(observation_id='synthetic-observation', level=level, supplied_outcome=outcome,
                provenance=PROVENANCE, references=references)
    args.update(changes)
    return ro.report(**args)


class ObservationTests(unittest.TestCase):
    def refuses(self, operation):
        with self.assertRaisesRegex(ro.ObservationError, '^invalid_result_observation$') as caught:
            operation()
        self.assertIsNone(caught.exception.__context__)

    def test_all_explicit_categories_never_promote_authority(self):
        for level in ro.LEVELS:
            result = report(level, 'unknown' if level == 'unknown' else 'observed')
            self.assertEqual(result.level, level)
            for field in ('actual_alert', 'deployed_rule', 'backend_authority', 'negative_verdict'):
                self.assertEqual(getattr(result, field), 'not_established')
            self.assertEqual(result.source_completeness, 'unverified')
            self.assertEqual(result.receipt_verification, 'reference_metadata_only')
            self.assertEqual(result.disposition, 'unknown' if level == 'unknown' else 'supplied_observation')

    def test_empty_unknown_and_missing_are_distinct_without_negative_claim(self):
        for level in ro.LEVELS[:-1]:
            empty = report(level, 'empty')
            expected = 'unknown' if level in ('actual_alert_evidence', 'deployed_rule_evidence') else 'empty_supplied_result'
            self.assertEqual(empty.disposition, expected)
            self.assertEqual(report(level, 'unknown').disposition, 'unknown')
            self.assertEqual(report(level, 'empty', references=()).reason, 'missing_receipt_reference')
            self.assertNotEqual(empty.digest, report(level, 'unknown').digest)
        self.refuses(lambda: report('unknown', 'observed'))

    def test_actual_shipped_coverage_receipt_is_only_shadow_metadata(self):
        raw = json.dumps(dict(schema_version=1, source_id='synthetic-source', mapping_version='synthetic-v1',
                              window=dict(start='2026-12-02T00:00:00Z', end='2026-12-02T00:01:00Z'),
                              expected_marker_ids=['synthetic-marker'], batch_ndjson='')).encode()
        receipt = marker_coverage.report(raw)
        reference = ro.Reference('marker_coverage_receipt', 'd' * 64, sha256(receipt).hexdigest())
        result = report('shadow_observation', 'unknown', references=(reference,))
        self.assertEqual(result.references[0].receipt_sha256, sha256(receipt).hexdigest())
        self.assertEqual(result.disposition, 'unknown')
        self.refuses(lambda: report('actual_alert_evidence', references=(reference,)))
        self.refuses(lambda: report('deployed_rule_evidence', references=(reference,)))
        self.assertNotIn('batch_ndjson', json.dumps(result.metadata()))

    def test_bound_identity_determinism_and_detachment(self):
        a = ro.Reference('offline_correlation_receipt', '1' * 64, '2' * 64)
        b = ro.Reference('offline_correlation_receipt', '3' * 64, '4' * 64)
        result = report(references=(a, b))
        self.assertEqual(result.digest, report(references=(b, a)).digest)
        for changes in (dict(observation_id='other'), dict(provenance=replace(PROVENANCE, fixture_revision='v2')),
                        dict(references=(replace(a, receipt_sha256='5' * 64), b))):
            self.assertNotEqual(result.digest, report(**changes).digest)
        metadata = result.metadata()
        metadata['references'][0]['receipt_sha256'] = 'changed'
        self.assertEqual(result.references[0].receipt_sha256, '2' * 64)
        with self.assertRaises(FrozenInstanceError):
            result.level = 'deployed_rule_evidence'

    def test_closed_types_duplicates_forgery_and_bounds(self):
        for changes in (dict(observation_id='PRIVATE\n'), dict(provenance=object.__new__(ro.SyntheticProvenance)),
                        dict(references=(object.__new__(ro.Reference),)), dict(references=[]),
                        dict(provenance=replace(PROVENANCE, input_sha256='bad')),
                        dict(references=(ro.Reference('offline_correlation_receipt', 'b' * 64, 'c' * 64),) * 2),
                        dict(references=(None,) * 33)):
            self.refuses(lambda changes=changes: report(**changes))
        self.refuses(lambda: ro.report(observation_id='id', level='deployed', supplied_outcome='observed', provenance=PROVENANCE))
        self.refuses(lambda: report(outcome='complete'))
        references = tuple(ro.Reference('offline_correlation_receipt', f'{i:064x}', 'a' * 64) for i in range(32))
        self.assertEqual(len(report(references=references).references), 32)


if __name__ == '__main__':
    unittest.main()

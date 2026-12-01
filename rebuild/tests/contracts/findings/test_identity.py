"""Synthetic supplied passive observations only; no scanner/target activity."""
import copy
from dataclasses import FrozenInstanceError
from pathlib import Path
import sys
import traceback
import unittest


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
try:
    from packages.contracts.findings import identity as f
finally:
    sys.path.pop(0)


CASE = '00000000-0000-0000-0000-000000000001'


def evidence(**changes):
    value = {'id': '00000000-0000-0000-0000-000000000002',
             'association_id': '00000000-0000-0000-0000-000000000003',
             'sha256': 'a' * 64, 'kind': 'bytes', 'start': 0, 'end': 10, 'encoding': None}
    value.update(changes)
    return value


def record(**changes):
    value = {'case_id': CASE, 'scope_id': 'passive-scope-1', 'detector_id': 'synthetic-review-1',
             'subject_id': 'supplied-subject-1', 'observed_revision': 'revision-1',
             'status': 'suspected', 'evidence': (evidence(),)}
    value.update(changes)
    return value


class FindingProof(unittest.TestCase):
    def test_repeat_import_and_permutation_are_identical_with_exact_counts(self):
        first = record()
        other = record(subject_id='subject-2', status='unresolved')
        result = f.group_observations((first, copy.deepcopy(first), other))
        self.assertEqual(result, f.group_observations((first, copy.deepcopy(first), other)))
        self.assertEqual(result, f.group_observations((other, first, copy.deepcopy(first))))
        self.assertEqual((result.counts.supplied, result.counts.unique_observations,
                          result.counts.exact_duplicates, result.counts.findings), (3, 2, 1, 2))
        self.assertEqual((result.counts.suspected, result.counts.unresolved,
                          result.counts.indeterminate_findings), (1, 1, 2))

    def test_stable_finding_is_separate_from_revision_status_and_evidence(self):
        first = record(status='reproduced')
        revised = record(observed_revision='revision-2', status='reproduced',
                         evidence=(evidence(id='00000000-0000-0000-0000-000000000004',
                                            association_id='00000000-0000-0000-0000-000000000006', sha256='b' * 64),))
        one = f.group_observations((first,)).findings[0]
        two = f.group_observations((revised,)).findings[0]
        self.assertEqual(one.identity, two.identity)
        self.assertNotEqual(one.observations[0].identity, two.observations[0].identity)
        combined = f.group_observations((first, revised)).findings[0]
        self.assertEqual(len(combined.observations), 2)
        self.assertFalse(combined.status_conflict)
        self.assertFalse(combined.revision_conflict)
        self.assertFalse(combined.indeterminate)  # Supplied coherent evidence, not verified reproduction.
        self.assertEqual(combined.supplied_status, 'reproduced')
        for changes in ({'case_id': '00000000-0000-0000-0000-000000000005'},
                        {'scope_id': 'other'}, {'detector_id': 'other'}, {'subject_id': 'other'}):
            self.assertNotEqual(one.identity, f.group_observations((record(**changes),)).findings[0].identity)

    def test_state_and_same_revision_conflicts_retain_all_unique_observations(self):
        first = record(status='reproduced')
        rejected = record(status='rejected', observed_revision='revision-2')
        result = f.group_observations((first, first, rejected))
        finding = result.findings[0]
        self.assertTrue(finding.status_conflict)
        self.assertTrue(finding.indeterminate)
        self.assertIsNone(finding.supplied_status)
        self.assertEqual(finding.exact_duplicates, 1)
        self.assertEqual(len(finding.observations), 2)
        self.assertEqual(result.counts.conflicting_findings, 1)
        self.assertEqual((result.counts.reproduced, result.counts.rejected), (1, 1))
        divergent = record(status='reproduced', evidence=(evidence(id='00000000-0000-0000-0000-000000000004'),))
        finding = f.group_observations((first, divergent)).findings[0]
        self.assertFalse(finding.status_conflict)
        self.assertTrue(finding.revision_conflict)
        self.assertTrue(finding.indeterminate)
        self.assertEqual(len(finding.observations), 2)

    def test_missing_evidence_and_indeterminate_statuses_stay_visible(self):
        for status in f.STATUSES:
            finding = f.group_observations((record(status=status, evidence=()),)).findings[0]
            self.assertTrue(finding.indeterminate)
            self.assertEqual(finding.supplied_status, status)
            self.assertEqual(finding.observations[0].evidence, ())
        for status in ('suspected', 'unresolved'):
            self.assertTrue(f.group_observations((record(status=status),)).findings[0].indeterminate)

    def test_location_dto_bounds_encoding_and_immutable_references(self):
        ref = evidence(kind='lines', start=1, end=1, encoding='utf-8')
        supplied = record(evidence=(ref,))
        result = f.group_observations((supplied,))
        retained = result.findings[0].observations[0].evidence[0]
        ref['sha256'] = 'b' * 64
        supplied['status'] = 'rejected'
        self.assertEqual(retained.sha256, 'a' * 64)
        self.assertEqual(result.findings[0].supplied_status, 'suspected')
        with self.assertRaises(FrozenInstanceError): retained.start = 50
        for changes in ({'start': 10}, {'end': 0}, {'start': True}, {'end': 2**63},
                        {'kind': 'lines', 'start': 0, 'encoding': 'utf-8'},
                        {'kind': 'lines', 'start': 1, 'encoding': None},
                        {'encoding': 'utf-8'}, {'sha256': 'A' * 64}, {'extra': 'PRIVATE_PAYLOAD'}):
            with self.subTest(changes=changes):
                with self.assertRaises(f.FindingIdentityError):
                    f.group_observations((record(evidence=(evidence(**changes),)),))

    def test_reference_identity_redefinition_is_integrity_error_not_dedup(self):
        with self.assertRaisesRegex(f.FindingIdentityError, '^evidence_reference_conflict$'):
            f.group_observations((record(), record(subject_id='other', evidence=(evidence(sha256='b' * 64),))))
        with self.assertRaisesRegex(f.FindingIdentityError, '^duplicate_evidence_reference$'):
            f.group_observations((record(evidence=(evidence(), evidence())),))
        refs = (evidence(), evidence(id='00000000-0000-0000-0000-000000000004'))
        result = f.group_observations((record(evidence=refs), record(evidence=tuple(reversed(refs)))))
        self.assertEqual(result.counts.exact_duplicates, 1)

    def test_association_digest_is_immutable_across_distinct_locations_and_findings(self):
        first = evidence()
        other_location = evidence(id='00000000-0000-0000-0000-000000000004', start=10, end=20)
        changed_digest = dict(other_location, sha256='b' * 64)
        for records in ((record(evidence=(first, changed_digest)),),
                        (record(evidence=(first,)), record(subject_id='other', evidence=(changed_digest,))),
                        (record(subject_id='other', evidence=(changed_digest,)), record(evidence=(first,)))):
            with self.subTest(records=records):
                with self.assertRaisesRegex(f.FindingIdentityError, '^association_digest_conflict$'):
                    f.group_observations(records)
        coherent = (record(evidence=(first, other_location)),
                    record(subject_id='other', evidence=(other_location,)))
        result = f.group_observations(coherent)
        self.assertEqual(result.counts.findings, 2)
        self.assertEqual(result.counts.unique_observations, 2)
        self.assertEqual(result, f.group_observations(tuple(reversed(coherent))))
        retained = tuple(ref for finding in result.findings for observation in finding.observations
                         for ref in observation.evidence)
        self.assertEqual({ref.sha256 for ref in retained}, {'a' * 64})
        self.assertEqual({ref.id for ref in retained}, {first['id'], other_location['id']})

    def test_closed_bounded_records_and_strict_scalar_identity(self):
        self.assertEqual(f.group_observations(()).counts.supplied, 0)
        for invalid in ([], (record(),) * (f.MAX_RECORDS + 1), (dict(record(), role='PRIVATE_SECRET'),),
                        (record(status='verified'),), (record(evidence=[]),),
                        (record(evidence=(evidence(),) * (f.MAX_EVIDENCE_PER_OBSERVATION + 1)),)):
            with self.assertRaises(f.FindingIdentityError): f.group_observations(invalid)
        for field in ('scope_id', 'detector_id', 'subject_id', 'observed_revision'):
            for value in ('', ' padded', 'bad\n', '\ud83d\ude80', True):
                with self.assertRaises(f.FindingIdentityError): f.group_observations((record(**{field: value}),))
            self.assertEqual(f.group_observations((record(**{field: '\U0001f680'}),)).counts.findings, 1)
        for value in ('00000000-0000-0000-0000-000000000000', 'not-uuid', 1):
            with self.assertRaises(f.FindingIdentityError): f.group_observations((record(case_id=value),))

    def test_errors_do_not_echo_supplied_diagnostics(self):
        supplied = record(evidence=(evidence(kind='PRIVATE_SECRET'),))
        try:
            f.group_observations((supplied,))
        except f.FindingIdentityError as error:
            self.assertIsNone(error.__context__)
            self.assertIsNone(error.__cause__)
            self.assertNotIn('PRIVATE_SECRET', str(error) + repr(error) + ''.join(traceback.format_exception(error)))
        else:
            self.fail('Malformed reference yielded a successful grouped result')


if __name__ == '__main__':
    unittest.main()

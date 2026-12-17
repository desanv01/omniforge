"""Only supplied synthetic XML and inert numeric rule source."""
from dataclasses import asdict, replace, FrozenInstanceError
import json
import unittest
from packages.contracts.detection import rule_event_preview as adapter

c = adapter.compiler
ID = '12345678-1234-4234-8234-123456789abc'
TIME = '2026-12-17T00:00:00Z'


def compiled(selection=None):
    raw = json.dumps(dict(title='Synthetic exact PID', id=ID,
        logsource=dict(product='windows', category='process_creation'),
        detection=dict(selection={'ProcessId': 42} if selection is None else selection, condition='selection'))).encode()
    rule = c.revisions.RuleRevision(ID, 'v1', c.revisions.FORMAT, raw, c.revisions.OWNERSHIP)
    mapping = c.Mapping('v1', tuple(c.FIELDS.items()))
    return c.compile_preview(rule, mapping=mapping, expected_rule_identity=rule.identity,
                             expected_mapping_sha256=c.mapping_digest(mapping))


def event(name='event-1', pid=42, parent=None, **changes):
    extra = '' if parent is None else f'<Data Name="ParentProcessId">{parent}</Data>'
    raw = (f'<Event xmlns="{adapter.endpoint.EVENT_NAMESPACE}"><System>'
        f'<Provider Name="{adapter.endpoint.PROVIDER}" Guid="{adapter.endpoint.PROVIDER_GUID}"/>'
        f'<EventID>1</EventID><Version>5</Version><Channel>{adapter.endpoint.CHANNEL}</Channel>'
        f'<TimeCreated SystemTime="{TIME}"/></System><EventData>'
        '<Data Name="ProcessGuid">{12345678-1234-4234-8234-123456789abc}</Data>'
        f'<Data Name="ProcessId">{pid}</Data>{extra}'
        '<Data Name="Image">PRIVATE_SYNTHETIC_BODY</Data></EventData></Event>').encode()
    values = dict(source_id='synthetic-source', event_id=name, mapping_version=adapter.endpoint.PROFILE,
                  original_bytes=raw, event_timestamp=TIME, ingest_timestamp='2026-12-17T01:00:00Z')
    values.update(changes)
    return adapter.ep.EventProvenance(**values)


def run(records=(), plan=None, **changes):
    args = dict(records=records, source_id='synthetic-source', batch_complete=True,
                fixture_id='synthetic-fixture', fixture_revision='v1')
    args.update(changes)
    return adapter.evaluate(compiled() if plan is None else plan, **args)


class EventPreviewTests(unittest.TestCase):
    def test_actual_sysmon_derived_row_matches_and_binds_original(self):
        record = event()
        result = run((record, event('miss', 43)))
        evaluation = result.evaluation
        self.assertEqual((len(evaluation.matches), len(evaluation.nonmatches), evaluation.unknown), (1, 1, ()))
        reference = next(item for item in result.references if item.provenance_identity == record.identity)
        self.assertEqual(reference.original_sha256, record.sha256)
        self.assertIn(reference.derived_row_sha256, evaluation.matches)
        self.assertIsNotNone(reference.endpoint_identity)
        direct = c.evaluate(compiled(), rows=({'row_id': record.identity, 'fields': {'event_id': 1, 'process_id': 42}},),
                            batch_complete=True, fixture_id='synthetic-fixture', fixture_revision='v1')
        self.assertEqual(run((record,)).evaluation, direct)
        self.assertEqual(evaluation.observation.actual_alert, 'not_established')
        self.assertEqual(result.source_coverage, 'unknown')
        self.assertNotIn('PRIVATE_SYNTHETIC_BODY', json.dumps(result.metadata()))
        self.assertNotIn('process_id', json.dumps(result.metadata()))

    def test_unknowns_and_incomplete_witness_never_promote(self):
        bad_events = [event(mapping_version='other'), event(source_id='foreign'),
                      event(original_bytes=b'<broken'), event(event_timestamp=None),
                      event(event_timestamp='2026-12-17T00:00:01Z')]
        for bad in bad_events:
            result = run((event('witness'), bad))
            self.assertEqual(len(result.evaluation.matches), 1)
            self.assertEqual(len(result.evaluation.unknown), 1)
            self.assertEqual(result.evaluation.observation.disposition, 'unknown')
        self.assertEqual(run((event(),), batch_complete=False).evaluation.observation.disposition, 'unknown')
        self.assertEqual(run().evaluation.observation.disposition, 'empty_supplied_result')
        self.assertEqual(run(batch_complete=False).evaluation.observation.disposition, 'unknown')

    def test_optional_parent_field_unknown_or_exact_without_defaults(self):
        plan = compiled({'ParentProcessId': 7})
        self.assertEqual(len(run((event(),), plan).evaluation.unknown), 1)
        self.assertEqual(len(run((event(parent=7),), plan).evaluation.matches), 1)
        self.assertEqual(len(run((event(parent=8),), plan).evaluation.nonmatches), 1)

    def test_determinism_original_changes_and_frozen_metadata(self):
        a, b = event(), event('two', 43)
        first = run((a, b))
        self.assertEqual(first, run((b, a)))
        changed = event(original_bytes=a.original_bytes.replace(b'PRIVATE_SYNTHETIC_BODY', b'INERT_RECODED_BODY'))
        self.assertNotEqual(run((a,)).event_manifest_sha256, run((changed,)).event_manifest_sha256)
        metadata = first.metadata()
        metadata['references'][0]['derivation'] = 'changed'
        self.assertNotEqual(first.metadata(), metadata)
        with self.assertRaises(FrozenInstanceError):
            first.references[0].original_size = 0

    def test_fixed_refusal_duplicates_forgery_and_bounds(self):
        bad_plan = replace(compiled(), digest='0' * 64)
        cases = [lambda: run((event(), event())), lambda: run((object.__new__(adapter.ep.EventProvenance),)),
                 lambda: run((None,) * 257), lambda: run(records=[]), lambda: run(plan=bad_plan),
                 lambda: run((event(),), source_id='bad\n'),
                 lambda: run(tuple(event(str(i), original_bytes=b'x' * adapter.ep.MAX_ORIGINAL_BYTES) for i in range(3)))]
        for operation in cases:
            with self.assertRaisesRegex(adapter.EventPreviewError, '^rule_event_preview_refused$') as caught:
                operation()
            self.assertIsNone(caught.exception.__context__)


if __name__ == '__main__':
    unittest.main()

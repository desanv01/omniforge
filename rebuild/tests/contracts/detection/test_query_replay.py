"""Offline canonical receipts and actual typed Sysmon filtering only."""
from dataclasses import replace, FrozenInstanceError
import json
import unittest
from unittest.mock import patch
from packages.contracts.detection import query_replay as replay

q = replay.preview
START, END, OBS = '2026-12-09T00:00:00Z', '2026-12-09T00:01:00Z', '2026-12-09T01:00:00Z'
REQUEST = q.Request('fixture', START, END, (q.Selector('process_id', 42),), 2)
POLICY = replay.Policy('policy-v1', 'fixture', q.endpoint.PROFILE, ('process_id',), 3, 4096, 2, 60)


def record(name='event', pid=42):
    raw = (f'<Event xmlns="{q.endpoint.EVENT_NAMESPACE}"><System>'
           f'<Provider Name="{q.endpoint.PROVIDER}" Guid="{q.endpoint.PROVIDER_GUID}"/>'
           f'<EventID>1</EventID><Version>5</Version><Channel>{q.endpoint.CHANNEL}</Channel>'
           f'<TimeCreated SystemTime="{START}"/></System><EventData>'
           '<Data Name="ProcessGuid">{12345678-1234-4234-8234-123456789abc}</Data>'
           f'<Data Name="ProcessId">{pid}</Data></EventData></Event>').encode()
    return q.ep.EventProvenance('fixture', name, q.endpoint.PROFILE, raw, START, OBS)


def run(raw=None, records=(), policy=POLICY, **changes):
    args = dict(current_policy=policy, records=records, batch_complete=True, observed_at=OBS)
    args.update(changes)
    return replay.replay(replay.create(REQUEST, policy=POLICY).canonical if raw is None else raw, **args)


class ReplayTests(unittest.TestCase):
    def refuses(self, operation):
        with self.assertRaisesRegex(replay.ReplayError, '^passive_query_replay_refused$') as caught:
            operation()
        self.assertIsNone(caught.exception.__context__)

    def test_exact_wire_replay_equals_original_filter_and_binding(self):
        receipt = replay.create(REQUEST, policy=POLICY)
        self.assertEqual(replay.parse(receipt.canonical), receipt)
        result = run(records=(record(), record('other', 43)))
        self.assertEqual(result.filter_result, q.apply(REQUEST, records=(record(), record('other', 43)),
                                                     batch_complete=True, observed_at=OBS))
        self.assertEqual(result.receipt_sha256, receipt.digest)
        self.assertEqual(result.filter_result.matched_count, 1)
        self.assertEqual(result, run(records=(record(), record('other', 43))))
        with self.assertRaises(FrozenInstanceError):
            receipt.request.result_limit = 100

    def test_stale_mismatched_policy_and_source_rejected_before_filter(self):
        with patch.object(q, 'apply', side_effect=AssertionError('must not evaluate')) as apply:
            for policy in (replace(POLICY, revision='policy-v2'), replace(POLICY, max_results=1),
                           replace(POLICY, source_id='other'), replace(POLICY, allowed_fields=()),
                           object.__new__(replay.Policy)):
                self.refuses(lambda policy=policy: run(policy=policy))
            self.assertEqual(apply.call_count, 0)

    def test_strict_canonical_no_missing_default_widening(self):
        receipt = replay.create(REQUEST, policy=POLICY)
        self.refuses(lambda: replay.parse(receipt.canonical.rstrip(b'\n')))
        self.refuses(lambda: replay.parse(b' ' + receipt.canonical))
        self.refuses(lambda: replay.parse(b'{"schema":"x","schema":"y"}'))
        for target, field in (('request', 'selectors'), ('request', 'result_limit'), ('policy', 'revision')):
            value = json.loads(receipt.canonical)
            del value[target][field]
            self.refuses(lambda value=value: replay.parse(replay._json(value)))
        value = json.loads(receipt.canonical)
        value['preview_digest'] = '0' * 64
        self.refuses(lambda: replay.parse(replay._json(value)))
        self.refuses(lambda: replay.parse(bytes(replay.MAX_RECEIPT_BYTES + 1)))

    def test_effective_policy_bounds_and_selector_allowlist(self):
        for request in (replace(REQUEST, result_limit=3), replace(REQUEST, source_id='other'),
                        replace(REQUEST, selectors=(q.Selector('parent_process_id', 1),)),
                        replace(REQUEST, end='2026-12-09T00:01:01Z')):
            self.refuses(lambda request=request: replay.create(request, policy=POLICY))
        self.refuses(lambda: run(records=(record(),) * 4))
        tiny = replace(POLICY, max_bytes=1)
        raw = replay.create(REQUEST, policy=tiny).canonical
        self.refuses(lambda: run(raw, (record(),), tiny))
        self.refuses(lambda: replay.create(REQUEST, policy=replace(POLICY, max_records=True)))

    def test_known_empty_incomplete_unknown_preserved_and_no_raw_output(self):
        self.assertEqual(run().filter_result.status, 'known_empty_supplied_filter')
        self.assertEqual(run(batch_complete=False).filter_result.status, 'incomplete')
        self.assertEqual(run(observed_at=START).filter_result.status, 'incomplete')
        self.assertEqual(run().filter_result.source_coverage, 'unknown')
        malformed = q.ep.EventProvenance('fixture', 'unknown', q.endpoint.PROFILE, b'PRIVATE', START, OBS)
        result = run(records=(malformed,))
        self.assertEqual(result.filter_result.status, 'incomplete')
        self.assertIn('unsupported_endpoint_record', result.filter_result.reasons)
        self.assertEqual(result.filter_result.native_alert, 'not_established')


if __name__ == '__main__':
    unittest.main()

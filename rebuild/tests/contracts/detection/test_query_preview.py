"""Synthetic normalized Sysmon only; no query dispatch."""
from dataclasses import replace, FrozenInstanceError
import unittest
from packages.contracts.detection import query_preview as q

TIME = '2026-12-08T00:00:00Z'
END = '2026-12-08T00:01:00Z'
OBSERVED = '2026-12-08T01:00:00Z'
REQUEST = q.Request('fixture-source', TIME, END)


def record(name='one', pid=12):
    raw = (f'<Event xmlns="{q.endpoint.EVENT_NAMESPACE}"><System>'
           f'<Provider Name="{q.endpoint.PROVIDER}" Guid="{q.endpoint.PROVIDER_GUID}"/>'
           f'<EventID>1</EventID><Version>5</Version><Channel>{q.endpoint.CHANNEL}</Channel>'
           f'<TimeCreated SystemTime="{TIME}"/></System><EventData>'
           '<Data Name="ProcessGuid">{12345678-1234-4234-8234-123456789abc}</Data>'
           f'<Data Name="ProcessId">{pid}</Data></EventData></Event>').encode()
    return q.ep.EventProvenance('fixture-source', name, q.endpoint.PROFILE, raw, TIME, OBSERVED)


def apply(request=REQUEST, records=(), **changes):
    args = dict(records=records, batch_complete=True, observed_at=OBSERVED)
    args.update(changes)
    return q.apply(request, **args)


class QueryTests(unittest.TestCase):
    def test_preview_same_filter_exact_match_and_metadata_only(self):
        request = replace(REQUEST, selectors=(q.Selector('process_id', 12),))
        planned = q.preview(request)
        self.assertIn('process_id equals 12', planned.text)
        result = apply(request, (record(), record('two', 13)))
        self.assertEqual(result.preview_digest, planned.digest)
        self.assertEqual((result.status, result.matched_count), ('matched_supplied_records', 1))
        self.assertEqual(result.matches[0].content_sha256, record().sha256)
        self.assertEqual(result.source_coverage, 'unknown')
        self.assertEqual(result.native_alert, 'not_established')
        with self.assertRaises(FrozenInstanceError):
            planned.request.result_limit = 2

    def test_canonical_selectors_digest_changes_and_order(self):
        a, b = q.Selector('process_id', 12), q.Selector('parent_process_id', 1)
        self.assertEqual(q.preview(replace(REQUEST, selectors=(a, b))), q.preview(replace(REQUEST, selectors=(b, a))))
        self.assertNotEqual(q.preview(REQUEST).digest, q.preview(replace(REQUEST, result_limit=1)).digest)
        records = (record(), record('two'))
        self.assertEqual(apply(records=records), apply(records=records[::-1]))

    def test_known_empty_partial_unknown_and_cap(self):
        self.assertEqual(apply().status, 'known_empty_supplied_filter')
        self.assertEqual(apply(batch_complete=False).status, 'incomplete')
        self.assertEqual(apply(observed_at=TIME).status, 'incomplete')
        request = replace(REQUEST, selectors=(q.Selector('process_id', 99),))
        self.assertEqual(apply(request, (record(),)).status, 'known_empty_supplied_filter')
        unknown = q.ep.EventProvenance('fixture-source', 'id', 'other', b'inert', TIME, OBSERVED)
        self.assertIn('unsupported_source_mapping', apply(records=(unknown,)).reasons)
        capped = apply(replace(REQUEST, result_limit=1), (record(), record('two')))
        self.assertEqual((capped.status, capped.matched_count, len(capped.matches)), ('incomplete', 2, 1))

    def test_refuse_language_duplicates_forgery_and_bounds(self):
        for operation in (lambda: q.preview(replace(REQUEST, source_id='source | query')),
                          lambda: q.preview(replace(REQUEST, selectors=(q.Selector('command_line', '*'),))),
                          lambda: q.preview(replace(REQUEST, selectors=(q.Selector('process_id', True),))),
                          lambda: q.preview(replace(REQUEST, selectors=(q.Selector('process_id', 1),) * 2)),
                          lambda: q.preview(object.__new__(q.Request)),
                          lambda: apply(records=(object.__new__(q.ep.EventProvenance),)),
                          lambda: apply(records=(record(), record())),
                          lambda: apply(records=(None,) * 257),
                          lambda: q.preview(replace(REQUEST, result_limit=101))):
            with self.assertRaisesRegex(q.PreviewError, '^passive_query_preview_refused$') as caught:
                operation()
            self.assertIsNone(caught.exception.__context__)


if __name__ == '__main__':
    unittest.main()

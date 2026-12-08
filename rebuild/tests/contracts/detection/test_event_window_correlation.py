"""Invented Sysmon XML and normalized log windows; no Windows queries."""
import base64
from dataclasses import replace, FrozenInstanceError
import json
import unittest
from packages.contracts.detection import event_window_correlation as c

TIME = '2026-12-08T00:00:00Z'
CONTEXT = c.windows.Context('synthetic-endpoint', 'event-provenance-v1', 'normalized-event-ndjson-v1',
                           c.endpoint.PROFILE, TIME, '2026-12-08T00:01:00Z', '2026-12-08T01:00:00Z', True)


def xml(time=TIME):
    return (f'<Event xmlns="{c.endpoint.EVENT_NAMESPACE}"><System>'
            f'<Provider Name="{c.endpoint.PROVIDER}" Guid="{c.endpoint.PROVIDER_GUID}"/>'
            f'<EventID>1</EventID><Version>5</Version><Channel>{c.endpoint.CHANNEL}</Channel>'
            f'<TimeCreated SystemTime="{time}"/><EventRecordID>12</EventRecordID></System>'
            '<EventData><Data Name="ProcessGuid">{12345678-1234-4234-8234-123456789abc}</Data>'
            '<Data Name="ProcessId">123</Data><Data Name="Image">PRIVATE_SYNTHETIC</Data>'
            '</EventData></Event>').encode()


def event(name='event-1', raw=None):
    return c.SuppliedEvent(CONTEXT.source_id, name, xml() if raw is None else raw, CONTEXT.observed_at)


def window(events=(), context=CONTEXT):
    rows = [dict(schema_version=1, source_id=item.source_id, event_id=item.event_id,
                 mapping_version=c.endpoint.PROFILE, event_timestamp=TIME,
                 ingest_timestamp=item.ingest_timestamp,
                 original_base64=base64.b64encode(item.original_xml).decode()) for item in events]
    raw = ('\n'.join(json.dumps(row) for row in rows) + ('\n' if rows else '')).encode()
    return c.windows.observe(raw, context=context)


def run(events=(), log=None, complete=True):
    return c.reconcile(events=events, endpoint_batch_complete=complete,
                       log_window=window(events) if log is None else log)


class CorrelationTests(unittest.TestCase):
    def test_actual_xml_and_window_exact_link_late_and_redaction(self):
        a = event()
        result = run((a,))
        self.assertEqual(result.status, 'linked_supplied_evidence')
        self.assertEqual(result.entries[0].disposition, 'linked_exact_supplied_event')
        self.assertEqual(result.entries[0].log_ingest, 'late_ingest')
        evidence = c.endpoint.parse_endpoint_event_evidence(a.original_xml, source_id=a.source_id,
                    source_event_id=a.event_id, ingest_timestamp=a.ingest_timestamp)
        self.assertEqual(result.entries[0].endpoint_identity, evidence.evidence_identity)
        self.assertEqual(result.entries[0].endpoint_sha256, evidence.source_sha256)
        self.assertNotIn('PRIVATE_SYNTHETIC', json.dumps(result.metadata()))
        self.assertEqual(result.source_coverage, 'unknown')
        self.assertEqual(result.alert, 'not_established')
        self.assertEqual(result.digest, run((a,)).digest)
        with self.assertRaises(FrozenInstanceError):
            result.status = 'complete'

    def test_missing_partial_empty_and_conflict_are_unresolved(self):
        a, b = event(), event('event-2')
        self.assertIn('missing_supplied_log', run((a,), window()).reasons)
        self.assertIn('missing_supplied_endpoint', run((), window((a,))).reasons)
        changed = event(raw=xml().replace(b'123</Data>', b'124</Data>'))
        self.assertIn('conflicting_content_or_time', run((a,), window((changed,))).reasons)
        self.assertIn('endpoint_batch_declared_partial', run((a,), complete=False).reasons)
        self.assertIn('log_window_unresolved', run((a,), window((a,), replace(CONTEXT, transport_complete=False))).reasons)
        self.assertEqual(run().status, 'unresolved')
        fixed_log = window((a, b))
        self.assertEqual(run((a, b), fixed_log), run((b, a), fixed_log))

    def test_unsupported_xml_and_outside_time_do_not_create_matches(self):
        for raw, reason in ((b'<truncated', 'endpoint_unsupported_or_malformed'),
                            (xml('2026-12-08T00:02:00Z'), 'endpoint_outside_window')):
            result = run((event(raw=raw),))
            self.assertEqual(result.status, 'unresolved')
            self.assertIn(reason, result.reasons)

    def test_closed_context_duplicate_forgery_and_bounds(self):
        a = event()
        for operation in (lambda: run((a, a)), lambda: run((replace(a, source_id='other'),)),
                          lambda: run((object.__new__(c.SuppliedEvent),), window()),
                          lambda: run((None,) * 257, window()), lambda: run((a,), log=object.__new__(c.windows.Receipt)),
                          lambda: run((a,), window((a,), replace(CONTEXT, mapping_version='other'))),
                          lambda: run((event(raw=b'x' * (c.ep.MAX_ORIGINAL_BYTES + 1)),), window())):
            with self.assertRaisesRegex(c.CorrelationError, '^event_window_correlation_refused$') as caught:
                operation()
            self.assertIsNone(caught.exception.__context__)


if __name__ == '__main__':
    unittest.main()

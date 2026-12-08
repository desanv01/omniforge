"""Invented offline Splunk export and shipped NDJSON fixtures only."""
import base64
from dataclasses import FrozenInstanceError, replace
from hashlib import sha256
import json
import unittest
from packages.contracts.detection import log_window_observation as log

START, END, OBSERVED = '2026-12-08T00:00:00Z', '2026-12-08T00:01:00Z', '2026-12-08T01:00:00Z'
CONTEXT = log.Context('synthetic-source', 'splunk-enterprise-9.0-results-json', 'splunk-results-json-v1',
                      'projected-id-time-raw-v1', START, END, OBSERVED, True)


def export(rows=None, **changes):
    value = dict(init_offset=0, messages=[], preview=False,
                 results=[dict(event_id='synthetic-1', _time=START, _raw='PRIVATE_SYNTHETIC')] if rows is None else rows)
    value.update(changes)
    return json.dumps(value).encode()


def receipt(raw=None, context=CONTEXT):
    return log.observe(export() if raw is None else raw, context=context)


class WindowTests(unittest.TestCase):
    def test_actual_splunk_export_digest_time_provenance_and_empty(self):
        raw = export()
        result = receipt(raw)
        self.assertEqual(result.raw_sha256, sha256(raw).hexdigest())
        self.assertEqual(result.status, 'observed_supplied_window')
        self.assertEqual(result.events[0].event_time_original, START)
        self.assertEqual(result.events[0].ingest_basis, 'observation_time_not_actual_ingest')
        self.assertEqual(result.events[0].content_sha256, sha256(b'PRIVATE_SYNTHETIC').hexdigest())
        metadata = result.metadata()
        self.assertNotIn('PRIVATE_SYNTHETIC', json.dumps(metadata))
        self.assertNotIn('event_id', json.dumps(metadata))
        self.assertEqual(metadata['query_execution'], 'not_verified')
        self.assertEqual(receipt(export([])).status, 'verified_empty_supplied_window')
        self.assertEqual(receipt(export([]), replace(CONTEXT, transport_complete=False)).status, 'unresolved')
        self.assertEqual(receipt(b'').status, 'unresolved')
        self.assertEqual(receipt().digest, result.digest)
        with self.assertRaises(FrozenInstanceError):
            result.events[0].disposition = 'alert'

    def test_preview_offset_messages_truncation_and_unsupported_mapping(self):
        for raw in (export(preview=True), export(init_offset=1), export(messages=[{'text': 'PRIVATE'}]),
                    export()[:-2], export([dict(_time=START, _raw='missing ID')])):
            self.assertEqual(receipt(raw).status, 'unresolved')
        for context in (replace(CONTEXT, profile='other'), replace(CONTEXT, source_version='other')):
            self.assertIn('unsupported_source_mapping', receipt(context=context).reasons)
        repeated = dict(event_id='id', _time=START, _raw='body')
        self.assertIn('duplicate_event_identity', receipt(export([repeated, repeated])).reasons)
        self.assertIn('conflicting_event_identity', receipt(export([repeated, dict(repeated, _raw='changed')])).reasons)

    def test_complementary_shipped_ndjson_late_unknown_and_wrong_source(self):
        context = replace(CONTEXT, profile='normalized-event-ndjson-v1', source_version='event-provenance-v1')
        row = dict(schema_version=1, source_id=CONTEXT.source_id, event_id='synthetic', mapping_version=CONTEXT.mapping_version,
                   event_timestamp=START, ingest_timestamp=OBSERVED,
                   original_base64=base64.b64encode(b'PRIVATE').decode())
        raw = (json.dumps(row) + '\n').encode()
        result = receipt(raw, context)
        self.assertEqual(result.events[0].disposition, 'late_ingest')
        self.assertEqual(result.status, 'observed_supplied_window')
        self.assertEqual(receipt(b'', context).status, 'verified_empty_supplied_window')
        for changes, reason in ((dict(event_timestamp=None), 'unknown_event_time'),
                                (dict(source_id='other'), 'unsupported_source_mapping')):
            self.assertIn(reason, receipt((json.dumps(dict(row, **changes)) + '\n').encode(), context).reasons)
        self.assertEqual(receipt(raw + b'{truncated', context).status, 'unresolved')

    def test_window_outside_future_and_partial_preserve_evidence(self):
        outside = export([dict(event_id='id', _time='2026-12-08T00:02:00Z', _raw='body')])
        self.assertIn('outside_window', receipt(outside).reasons)
        self.assertIn('future_event_time', receipt(context=replace(CONTEXT, observed_at='2026-12-07T23:59:00Z')).reasons)
        pending_empty = receipt(export([]), replace(CONTEXT, observed_at=START))
        self.assertEqual(pending_empty.status, 'unresolved')
        self.assertIn('window_not_closed_at_observation', pending_empty.reasons)
        partial = receipt(context=replace(CONTEXT, transport_complete=False))
        self.assertEqual(len(partial.events), 1)
        self.assertEqual(partial.status, 'unresolved')

    def test_deterministic_comparison_change_absence_stale_conflict(self):
        before = receipt()
        later = replace(CONTEXT, observed_at='2026-12-08T02:00:00Z')
        self.assertEqual(log.compare(before, before).disposition, 'exact_replay')
        self.assertEqual(log.compare(receipt(context=later), before).disposition, 'stale_candidate')
        self.assertEqual(log.compare(before, receipt(export([]))).disposition, 'conflicting_same_observation')
        result = log.compare(before, receipt(export([]), later))
        self.assertEqual(len(result.absent), 1)
        self.assertEqual(result.absence_meaning, 'supplied_candidate_only')
        changed = receipt(export([dict(event_id='synthetic-1', _time=START, _raw='new')]), later)
        self.assertEqual(len(log.compare(before, changed).changed), 1)
        self.assertEqual(log.compare(before, receipt(context=later)).changed, ())
        self.assertEqual(log.compare(before, receipt(context=replace(later, transport_complete=False))).disposition,
                         'unresolved_comparison')

    def test_same_instant_offset_spellings_cannot_create_forward_deltas(self):
        before = receipt()
        offset = replace(CONTEXT, observed_at='2026-12-08T09:00:00+08:00')
        after = receipt(export([]), offset)
        result = log.compare(before, after)
        self.assertEqual(result.disposition, 'conflicting_same_observation')
        self.assertEqual((result.added, result.absent, result.changed), ((), (), ()))
        self.assertEqual(after.context.observed_at, '2026-12-08T09:00:00+08:00')
        # Timestamp lexemes remain in receipt identity, even with identical bytes.
        recoded_time = receipt(context=offset)
        self.assertEqual(recoded_time.raw_sha256, before.raw_sha256)
        self.assertNotEqual(recoded_time.digest, before.digest)
        self.assertEqual(log.compare(before, recoded_time).disposition, 'conflicting_same_observation')
        self.assertEqual(log.compare(recoded_time, before).disposition, 'conflicting_same_observation')
        self.assertEqual(log.compare(recoded_time, recoded_time).disposition, 'exact_replay')

    def test_fixed_input_context_limits_and_forged_receipts(self):
        for operation in (lambda: receipt(bytes(log.MAX_BYTES + 1)), lambda: receipt(bytearray(b'x')),
                          lambda: receipt(context=object.__new__(log.Context)),
                          lambda: receipt(context=replace(CONTEXT, end='2026-12-10T00:00:00Z')),
                          lambda: log.compare(receipt(), object.__new__(log.Receipt)),
                          lambda: log.compare(receipt(), receipt(context=replace(CONTEXT, source_id='other')))):
            with self.assertRaisesRegex(log.WindowError, '^log_window_observation_refused$') as caught:
                operation()
            self.assertIsNone(caught.exception.__context__)
        self.assertEqual(receipt(export([{}] * 1001)).status, 'unresolved')
        self.assertEqual(receipt(b'{"preview":false,"preview":true}').status, 'unresolved')


if __name__ == '__main__':
    unittest.main()

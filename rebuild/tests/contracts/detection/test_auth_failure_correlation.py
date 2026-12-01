"""Only supplied normalized synthetic login fixtures; no credential attempts."""
import base64
from datetime import datetime, timedelta, timezone
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
ENTRY = ROOT / 'infra/detection/auth_failure_correlation.py'
SPEC = importlib.util.spec_from_file_location('offline_auth_correlation_entry', ENTRY)
cli = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cli)
START = datetime(2026, 12, 1, tzinfo=timezone.utc)
SUBJECT = 'subject-' + 'a' * 64


def event(index, seconds, *, subject=SUBJECT, outcome='failure', **changes):
    body = {'kind': 'login', 'outcome': outcome}
    if subject is not None: body['subject_key'] = subject
    value = {'schema_version': 1, 'source_id': cli.SOURCE, 'event_id': 'synthetic-event-' + str(index),
             'mapping_version': cli.MAPPING, 'event_timestamp': (START + timedelta(seconds=seconds)).isoformat(),
             'ingest_timestamp': '2026-12-01T01:00:00Z',
             'original_base64': base64.b64encode(json.dumps(body).encode()).decode()}
    value.update(changes)
    return value


def request(events, **changes):
    value = {'schema_version': 1, 'source_id': cli.SOURCE, 'mapping_version': cli.MAPPING,
             'window': {'start': START.isoformat(), 'end': (START + timedelta(hours=1)).isoformat()},
             'batch_complete': True, 'batch_ndjson': '\n'.join(json.dumps(item) for item in events) + '\n'}
    value.update(changes)
    return value


def encode(value):
    return json.dumps(value).encode()


class CorrelationProof(unittest.TestCase):
    def invoke(self, value):
        raw = encode(value) if type(value) is dict else value
        out, err = io.BytesIO(), io.BytesIO()
        status = cli.main([], stdin=io.BytesIO(raw), stdout=out, stderr=err)
        return status, out.getvalue(), err.getvalue()

    def result(self, value):
        code, out, err = self.invoke(value)
        self.assertEqual((code, err), (0, b''))
        result = json.loads(out)
        self.assertNotIn(b'original_base64', out)
        self.assertNotIn(b'PRIVATE', out)
        self.assertEqual(result['source_completeness'], 'unverified')
        self.assertEqual(result['actual_alert'], 'not_established')
        self.assertEqual(result['negative_verdict'], 'not_established')
        self.assertEqual(result['actions'], 'none')
        return result

    def test_actual_cli_five_failures_in_inclusive60seconds_bound_original_refs(self):
        events = [event(i, second) for i, second in enumerate((0, 15, 30, 45, 60))]
        value = request(events)
        process = subprocess.run([sys.executable, '-B', str(ENTRY)], input=encode(value),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, cwd=ROOT)
        self.assertEqual((process.returncode, process.stderr), (0, b''))
        self.assertEqual(process.stdout, self.invoke(value)[1])
        result = self.result(value)
        self.assertEqual(result['outcome'], 'matched')
        witness = result['correlations'][0]
        self.assertEqual(witness['failure_count'], 5)
        self.assertEqual(witness['interval_start_utc'], '2026-12-01T00:00:00Z')
        self.assertEqual(witness['interval_end_utc'], '2026-12-01T00:01:00Z')
        admitted = json.loads(cli.import_events.batch(value['batch_ndjson'].encode()))
        self.assertEqual({x['receipt_identity'] for x in witness['references']}, {x['identity'] for x in admitted['receipts']})

    def test_temporal_boundary_order_and_same_subject_are_exact(self):
        events = [event(i, second) for i, second in enumerate((0, 15, 30, 45, 60))]
        self.assertEqual(self.invoke(request(events)), self.invoke(request(list(reversed(events)))))
        events[-1] = event(4, 60.000001)
        self.assertEqual(self.result(request(events))['outcome'], 'not_observed_in_supplied_batch')
        events = [event(i, i, subject='subject-' + str(i) * 64) for i in range(5)]
        self.assertEqual(self.result(request(events))['correlations'], [])
        events = [event(i, i, outcome='success' if i == 4 else 'failure') for i in range(5)]
        result = self.result(request(events))
        self.assertEqual(result['supported_success_count'], 1)
        self.assertEqual(result['admitted_failure_count'], 4)
        self.assertEqual(result['correlations'], [])

    def test_matched_account_like_raw_event_ids_are_not_disclosed(self):
        events = [event(i, i, event_id='person' + str(i) + '@synthetic.example') for i in range(5)]
        value = request(events)
        result = self.result(value)
        self.assertEqual(result['outcome'], 'matched')
        out = self.invoke(value)[1]
        for supplied in events:
            self.assertNotIn(supplied['event_id'].encode(), out)
        self.assertNotIn(b'event_id', out)
        admitted = json.loads(cli.import_events.batch(value['batch_ndjson'].encode()))
        self.assertEqual(result['correlations'][0]['references'],
                         [{'receipt_identity': item['identity'], 'sha256': item['sha256']}
                          for item in admitted['receipts']])

    def test_highest_year_short_utc_window_does_not_overflow(self):
        events = [event(i, i, event_timestamp='9999-12-31T23:59:' + str(40 + i).zfill(2) + 'Z',
                        ingest_timestamp='9999-12-31T23:59:59Z') for i in range(5)]
        value = request(events, window={'start': '9999-12-31T23:59:40Z', 'end': '9999-12-31T23:59:59Z'})
        result = self.result(value)
        self.assertEqual(result['outcome'], 'matched')
        self.assertEqual(result['correlations'][0]['interval_end_utc'], '9999-12-31T23:59:44Z')

    def test_exact_duplicates_do_not_inflate_and_conflicting_ids_are_unresolved(self):
        one = event(1, 0)
        duplicate = self.result(request([one] * 5))
        self.assertEqual(duplicate['batch']['counts']['exact_duplicate'], 4)
        self.assertEqual(duplicate['admitted_failure_count'], 1)
        self.assertEqual(duplicate['correlations'], [])
        conflicting = self.result(request([one, dict(one, ingest_timestamp='2026-12-01T01:00:01Z')]))
        self.assertEqual(conflicting['unresolved_counts']['batch_conflict'], 2)
        self.assertEqual(conflicting['outcome'], 'unresolved')
        self.assertEqual(conflicting['correlations'], [])

    def test_missing_unsupported_scope_time_and_incomplete_are_visible(self):
        events = [event(0, 0, subject=None), event(1, 0, subject='PRIVATE_ACCOUNT'),
                  event(2, 0, original_base64=base64.b64encode(b'PRIVATE_BODY').decode()),
                  event(3, 0, source_id='foreign'), event(4, 0, mapping_version='other'),
                  event(5, 0, event_timestamp=None), event(6, -1)]
        result = self.result(request(events, batch_complete=False))
        for key in ('subject_missing', 'unsupported_subject', 'unsupported_event', 'wrong_source',
                    'wrong_mapping', 'source_time_unknown', 'outside_window', 'declared_incomplete'):
            self.assertEqual(result['unresolved_counts'][key], 1)
        self.assertEqual(result['outcome'], 'unresolved')
        self.assertEqual(result['correlations'], [])

    def test_match_can_coexist_with_explicit_unresolved_not_claiming_complete(self):
        events = [event(i, i) for i in range(5)]
        result = self.result(request(events, batch_complete=False))
        self.assertEqual(result['outcome'], 'matched_with_unresolved')
        self.assertEqual(len(result['correlations']), 1)
        malformed = self.result(request(events, batch_ndjson='PRIVATE_BAD\n'))
        self.assertEqual(malformed['unresolved_counts']['batch_malformed'], 1)
        refused = self.result(request(events, batch_ndjson=''))
        self.assertEqual(refused['unresolved_counts']['batch_refused'], 1)
        self.assertIsNone(refused['batch']['counts']['accepted'])

    def test_request_refusal_caps_and_fixed_safe_output(self):
        for value in (b'', b'\xff', b'{"PRIVATE_SECRET":NaN}',
                      encode(request([], source_id='unsupported')), encode(request([], schema_version=True)),
                      encode(request([], batch_complete=1)), encode(dict(request([]), command='PRIVATE_COMMAND'))):
            self.assertEqual(self.invoke(value), (2, b'', cli.INVALID_INPUT))
        with patch.object(cli, 'MAX_RESULT_BYTES', 10):
            self.assertEqual(self.invoke(request([event(1, 0)])), (2, b'', cli.INVALID_INPUT))
        # Exercise the same bounded-read branch with a smaller injected cap.
        with patch.object(cli, 'MAX_INPUT_BYTES', 16):
            self.assertEqual(self.invoke(b'x' * 17), (2, b'', cli.INVALID_INPUT))

    def test_actual_closed_stdout_stderr_and_injected_short_writer(self):
        value = request([event(i, i) for i in range(5)])
        for channel in ('stdout', 'stderr'):
            process = subprocess.Popen([sys.executable, '-B', str(ENTRY)], stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=ROOT)
            try:
                getattr(process, channel).close(); setattr(process, channel, None)
                out, err = process.communicate(input=encode(value) if channel == 'stdout' else b'{', timeout=10)
                self.assertEqual(process.returncode, 74)
                self.assertEqual((out, err), (None, cli.IO_FAILURE) if channel == 'stdout' else (b'', None))
            finally:
                if process.poll() is None:
                    process.kill(); process.communicate(timeout=5)
        class Short(io.BytesIO):
            def write(inner, data): return super().write(data[:5])
        out, err = Short(), io.BytesIO()
        self.assertEqual(cli.main([], stdin=io.BytesIO(encode(value)), stdout=out, stderr=err), 0)
        self.assertEqual(out.getvalue(), self.invoke(value)[1])


if __name__ == '__main__':
    unittest.main()

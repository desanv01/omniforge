"""Supplied synthetic marker metadata; no generation, probe or live query."""
import base64
import copy
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
ENTRY = ROOT / 'infra/detection/marker_coverage.py'
SPEC = importlib.util.spec_from_file_location('supplied_marker_entry', ENTRY)
cli = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cli)


def marker(marker_id='marker-1', **changes):
    value = {'schema_version': 1, 'source_id': 'synthetic-source', 'event_id': marker_id,
             'mapping_version': 'mapping-1', 'event_timestamp': '2026-12-01T14:00:00+08:00',
             'ingest_timestamp': '2026-12-01T06:00:30Z',
             'original_base64': base64.b64encode(b'PRIVATE_PAYLOAD').decode()}
    value.update(changes)
    return value


def batch(*events):
    return '\n'.join(json.dumps(item) for item in events) + '\n'


def request(**changes):
    value = {'schema_version': 1, 'source_id': 'synthetic-source', 'mapping_version': 'mapping-1',
             'window': {'start': '2026-12-01T06:00:00Z', 'end': '2026-12-01T06:01:00Z'},
             'expected_marker_ids': ['marker-1'], 'batch_ndjson': batch(marker())}
    value.update(changes)
    return value


def encode(value):
    return json.dumps(value).encode()


class MarkerProof(unittest.TestCase):
    def invoke(self, value):
        raw = encode(value) if type(value) is dict else value
        out, err = io.BytesIO(), io.BytesIO()
        status = cli.main([], stdin=io.BytesIO(raw), stdout=out, stderr=err)
        return status, out.getvalue(), err.getvalue()

    def result(self, value):
        status, out, err = self.invoke(value)
        self.assertEqual((status, err), (0, b''))
        self.assertNotIn(b'PRIVATE', out)
        self.assertNotIn(base64.b64encode(b'PRIVATE_PAYLOAD'), out)
        self.assertNotIn(b'original_base64', out)
        result = json.loads(out)
        self.assertEqual(result['source_completeness'], 'unverified')
        self.assertEqual(result['alert_verdict'], 'not_evaluated')
        self.assertEqual(result['negative_verdict'], 'not_established')
        return result

    def test_actual_binary_cli_complete_selected_fixture_with_explicit_nonclaims(self):
        value = request()
        process = subprocess.run([sys.executable, '-B', str(ENTRY)], input=encode(value),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, cwd=ROOT)
        self.assertEqual((process.returncode, process.stderr), (0, b''))
        self.assertEqual(process.stdout, self.invoke(value)[1])
        result = self.result(value)
        self.assertEqual(result['counts'], {'expected': 1, 'observed': 1, 'unresolved': 0, 'delayed_ingest': 0})
        self.assertEqual(result['selected_fixture_coverage'], 1)
        self.assertTrue(result['selected_fixture_complete'])
        self.assertFalse(result['has_unresolved'])
        self.assertEqual(result['markers'][0]['event_time_utc'], '2026-12-01T06:00:00Z')
        self.assertEqual(result['markers'][0]['ingest_time_utc'], '2026-12-01T06:00:30Z')

    def test_closed_window_inclusive_and_delayed_ingest_not_missing(self):
        for event_time in ('2026-12-01T06:00:00Z', '2026-12-01T06:01:00Z'):
            result = self.result(request(batch_ndjson=batch(marker(event_timestamp=event_time,
                ingest_timestamp='2026-12-01T06:05:00Z'))))
            self.assertEqual(result['counts']['observed'], 1)
            self.assertEqual(result['counts']['delayed_ingest'], 1)
            self.assertEqual(result['markers'][0]['reason'], 'observed_delayed_ingest')

    def test_missing_empty_and_no_expected_fixture_remain_unresolved(self):
        result = self.result(request(expected_marker_ids=['marker-1', 'missing']))
        self.assertEqual(result['counts']['unresolved'], 1)
        self.assertEqual(result['selected_fixture_coverage'], .5)
        self.assertEqual(result['markers'][1]['reason'], 'missing_supplied_marker')
        empty = self.result(request(batch_ndjson=''))
        self.assertEqual(empty['batch']['admission'], 'refused')
        self.assertIsNone(empty['batch']['counts']['accepted'])
        self.assertEqual(empty['markers'][0]['reason'], 'batch_refused')
        no_expected = self.result(request(expected_marker_ids=[]))
        self.assertIsNone(no_expected['selected_fixture_coverage'])
        self.assertFalse(no_expected['selected_fixture_complete'])
        self.assertTrue(no_expected['has_unresolved'])

    def test_scope_source_time_and_window_failures_are_distinct(self):
        cases = (({'source_id': 'other-source'}, 'wrong_source'),
                 ({'mapping_version': 'mapping-2'}, 'wrong_mapping'),
                 ({'event_timestamp': None}, 'source_time_unknown'),
                 ({'event_timestamp': '2026-12-01T05:59:59Z'}, 'outside_window'),
                 ({'event_timestamp': '2026-12-01T06:01:01Z'}, 'outside_window'))
        for changes, reason in cases:
            with self.subTest(reason=reason):
                result = self.result(request(batch_ndjson=batch(marker(**changes))))
                self.assertEqual(result['counts']['observed'], 0)
                self.assertEqual(result['markers'][0]['reason'], reason)
                self.assertTrue(result['has_unresolved'])

    def test_conflict_malformed_and_duplicates_preserve_import_coverage(self):
        conflict = self.result(request(batch_ndjson=batch(marker(), marker(mapping_version='other'))))
        self.assertEqual(conflict['batch']['counts']['conflict'], 2)
        self.assertEqual(conflict['markers'][0]['reason'], 'batch_evidence_unresolved')
        malformed = self.result(request(batch_ndjson='PRIVATE_BAD_JSON\n'))
        self.assertEqual(malformed['batch']['counts']['malformed'], 1)
        self.assertEqual(malformed['markers'][0]['reason'], 'batch_evidence_unresolved')
        partial = self.result(request(batch_ndjson=batch(marker()) + 'PRIVATE_BAD_JSON\n'))
        self.assertEqual(partial['counts']['observed'], 1)
        self.assertEqual(partial['selected_fixture_coverage'], 1)
        self.assertFalse(partial['selected_fixture_complete'])
        self.assertTrue(partial['has_unresolved'])
        duplicate = self.result(request(batch_ndjson=batch(marker(), marker())))
        self.assertEqual(duplicate['batch']['counts']['exact_duplicate'], 1)
        self.assertEqual(duplicate['counts']['observed'], 1)

    def test_request_closed_types_window_and_expected_identity_bounds(self):
        invalid = [b'', b'\xff', b'null', b'{"PRIVATE_SECRET":NaN}']
        for changes in ({'schema_version': True}, {'extra': 'PRIVATE_SECRET'}, {'expected_marker_ids': ['marker-1', 'marker-1']},
                        {'expected_marker_ids': ['m'] * 1001}, {'source_id': ' padded'}, {'batch_ndjson': None},
                        {'window': {'start': None, 'end': '2026-12-01T06:01:00Z'}},
                        {'window': {'start': '2026-12-01T06:02:00Z', 'end': '2026-12-01T06:01:00Z'}},
                        {'window': {'start': '2026-12-01T06:00:00-00:00', 'end': '2026-12-01T06:01:00Z'}}):
            invalid.append(encode(request(**changes)))
        invalid.append(encode(request()).replace(b'"schema_version": 1', b'"schema_version": 1, "schema_version": 1', 1))
        for value in invalid:
            with self.subTest(value=value[:60]):
                self.assertEqual(self.invoke(value), (2, b'', cli.INVALID_INPUT))

    def test_deterministic_order_and_global_input_result_limits(self):
        first = request(expected_marker_ids=['b', 'a'], batch_ndjson=batch(marker('b'), marker('a')))
        second = request(expected_marker_ids=['a', 'b'], batch_ndjson=batch(marker('a'), marker('b')))
        self.assertEqual(self.invoke(first), self.invoke(second))
        with patch.object(cli, 'MAX_RESULT_BYTES', 10):
            self.assertEqual(self.invoke(first), (2, b'', cli.INVALID_INPUT))
        class Infinite:
            consumed = 0
            def read(inner, size):
                self.assertLessEqual(size, 65536)
                inner.consumed += size
                return b'x' * size
        stream = Infinite(); out, err = io.BytesIO(), io.BytesIO()
        self.assertEqual(cli.main([], stdin=stream, stdout=out, stderr=err), 2)
        self.assertEqual(stream.consumed, cli.MAX_INPUT_BYTES + 1)
        self.assertEqual(out.getvalue(), b'')

    def test_actual_closed_stdout_and_stderr_readers_settle74(self):
        for channel in ('stdout', 'stderr'):
            process = subprocess.Popen([sys.executable, '-B', str(ENTRY)], stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=ROOT)
            try:
                getattr(process, channel).close(); setattr(process, channel, None)
                raw = encode(request()) if channel == 'stdout' else b'{'
                out, err = process.communicate(input=raw, timeout=10)
                self.assertEqual(process.returncode, 74)
                if channel == 'stdout':
                    self.assertEqual((out, err), (None, cli.IO_FAILURE))
                else:
                    self.assertEqual((out, err), (b'', None))
            finally:
                if process.poll() is None:
                    process.kill(); process.communicate(timeout=5)

    def test_injected_short_zero_invalid_and_closed_output_streams(self):
        raw = encode(request())
        expected = self.invoke(raw)[1]
        class Short(io.BytesIO):
            def write(inner, value):
                return super().write(value[:7])
        out, err = Short(), io.BytesIO()
        self.assertEqual(cli.main([], stdin=io.BytesIO(raw), stdout=out, stderr=err), 0)
        self.assertEqual((out.getvalue(), err.getvalue()), (expected, b''))
        for invalid in (0, None, -1, True, len(expected) + 1):
            class InvalidWrite:
                def write(inner, value): return invalid
                def flush(inner): self.fail('Invalid progress must not flush as success')
            err = io.BytesIO()
            self.assertEqual(cli.main([], stdin=io.BytesIO(raw), stdout=InvalidWrite(), stderr=err), 74)
            self.assertEqual(err.getvalue(), cli.IO_FAILURE)
        class PartialThenZero(io.BytesIO):
            def write(inner, value):
                return super().write(value[:5]) if inner.tell() == 0 else 0
        out, err = PartialThenZero(), io.BytesIO()
        self.assertEqual(cli.main([], stdin=io.BytesIO(raw), stdout=out, stderr=err), 74)
        self.assertEqual((out.getvalue(), err.getvalue()), (expected[:5], cli.IO_FAILURE))
        closed, err = io.BytesIO(), io.BytesIO()
        closed.close()
        self.assertEqual(cli.main([], stdin=io.BytesIO(raw), stdout=closed, stderr=err), 74)
        self.assertEqual(err.getvalue(), cli.IO_FAILURE)
        # Diagnostics also complete short writes, or settle IO74 if unavailable.
        out, err = io.BytesIO(), Short()
        self.assertEqual(cli.main([], stdin=io.BytesIO(b'{'), stdout=out, stderr=err), 2)
        self.assertEqual((out.getvalue(), err.getvalue()), (b'', cli.INVALID_INPUT))
        self.assertEqual(cli.main([], stdin=io.BytesIO(b'{'), stdout=io.BytesIO(), stderr=closed), 74)


if __name__ == '__main__':
    unittest.main()

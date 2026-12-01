"""Synthetic offline replay reports and real pipe behavior only."""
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
ENTRY = ROOT / 'infra/detection/replay_events.py'
SPEC = importlib.util.spec_from_file_location('offline_replay_entry', ENTRY)
cli = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cli)


def event(event_id='event-1', **changes):
    value = {'schema_version': 1, 'source_id': 'synthetic-source', 'event_id': event_id,
             'mapping_version': 'mapping-1', 'event_timestamp': None,
             'ingest_timestamp': '2026-12-01T06:00:00Z',
             'original_base64': base64.b64encode(b'PRIVATE_PAYLOAD').decode()}
    value.update(changes)
    return value


def ndjson(*events):
    return '\n'.join(json.dumps(value) for value in events) + '\n'


def request(baseline, candidate):
    return {'schema_version': 1, 'baseline': {'label': 'baseline', 'ndjson': baseline},
            'candidate': {'label': 'candidate', 'ndjson': candidate}}


def encode(value):
    return json.dumps(value).encode()


class ReplayProof(unittest.TestCase):
    def invoke(self, value):
        raw = encode(value) if type(value) is dict else value
        out, err = io.BytesIO(), io.BytesIO()
        code = cli.main([], stdin=io.BytesIO(raw), stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def result(self, value):
        code, out, err = self.invoke(value)
        self.assertEqual((code, err), (0, b''))
        self.assertNotIn(b'PRIVATE', out)
        self.assertNotIn(b'original_base64', out)
        self.assertNotIn(base64.b64encode(b'PRIVATE_PAYLOAD'), out)
        return json.loads(out)

    def test_actual_executable_new_and_exact_replay_without_original_output(self):
        value = request(ndjson(event()), ndjson(event(), event('new')))
        process = subprocess.run([sys.executable, '-B', str(ENTRY)], input=encode(value),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, cwd=ROOT)
        self.assertEqual((process.returncode, process.stderr), (0, b''))
        result = json.loads(process.stdout)
        self.assertEqual(result['counts'], {'new': 1, 'exact_replay': 1, 'differing': 0, 'unresolved': 0})
        self.assertFalse(result['has_unresolved'])
        self.assertEqual(process.stdout, self.invoke(value)[1])
        self.result(value)

    def test_changed_ingest_mapping_content_and_event_time_are_not_exact_replay(self):
        for changes, field in (({'ingest_timestamp': '2026-12-01T06:00:01Z'}, 'ingest_time_equal'),
                               ({'mapping_version': 'mapping-2'}, 'mapping_equal'),
                               ({'original_base64': 'eA=='}, 'content_equal'),
                               ({'event_timestamp': '2026-12-01T06:00:00Z'}, 'event_time_equal')):
            with self.subTest(changes=changes):
                result = self.result(request(ndjson(event()), ndjson(event(**changes))))
                self.assertEqual(result['counts']['differing'], 1)
                self.assertFalse(result['entries'][0][field])
                self.assertNotEqual(result['entries'][0]['baseline_identity'], result['entries'][0]['candidate_identity'])

    def test_import_duplicates_conflicts_and_malformed_counts_are_preserved(self):
        baseline = ndjson(event(), event())
        candidate = ndjson(event(), event(original_base64='eA==')) + '{"PRIVATE_SECRET":\n'
        result = self.result(request(baseline, candidate))
        self.assertEqual(result['baseline']['counts'], {'accepted': 1, 'exact_duplicate': 1, 'conflict': 0, 'malformed': 0})
        self.assertEqual(result['candidate']['counts'], {'accepted': 0, 'exact_duplicate': 0, 'conflict': 2, 'malformed': 1})
        self.assertEqual(result['entries'][0]['disposition'], 'unresolved')
        self.assertIsNone(result['entries'][0]['candidate_identity'])
        self.assertTrue(result['has_unresolved'])

    def test_unverified_baseline_never_establishes_new_and_refusals_are_explicit(self):
        for baseline in ('PRIVATE_BAD_JSON\n', ndjson(event(), event(original_base64='eA==')), '', '{}\n' * 1001):
            result = self.result(request(baseline, ndjson(event('new'))))
            self.assertEqual(result['counts']['new'], 0)
            self.assertEqual(result['counts']['unresolved'], 1)
            self.assertTrue(result['has_unresolved'])
        refused = self.result(request('', ''))
        self.assertEqual(refused['baseline']['admission'], 'refused')
        self.assertIsNone(refused['baseline']['record_count'])
        self.assertIsNone(refused['baseline']['counts']['malformed'])
        self.assertEqual(refused['entries'], [])
        self.assertTrue(refused['has_unresolved'])
        # Missing candidate is not deletion or exact replay.
        baseline_only = self.result(request(ndjson(event('only-before')), ndjson(event('only-after'))))
        self.assertEqual(baseline_only['counts']['unresolved'], 1)
        self.assertEqual(baseline_only['counts']['new'], 1)

    def test_pairs_remain_verifiable_despite_unrelated_incomplete_coverage(self):
        value = request(ndjson(event()) + 'PRIVATE_INVALID\n', ndjson(event()))
        result = self.result(value)
        self.assertEqual(result['counts']['exact_replay'], 1)
        self.assertTrue(result['has_unresolved'])
        self.assertTrue(result['entries'][0]['content_equal'])

    def test_closed_envelope_and_duplicate_keys_refuse_without_reflection(self):
        cases = [b'', b'\xff', b'null', b'{"PRIVATE_SECRET":NaN}', b'[' * 5 + b']' * 5]
        valid = request(ndjson(event()), ndjson(event()))
        for field in ('baseline', 'candidate'):
            other = copy.deepcopy(valid); other[field]['extra'] = 'PRIVATE_SECRET'; cases.append(encode(other))
            other = copy.deepcopy(valid); other[field]['ndjson'] = 1; cases.append(encode(other))
        other = copy.deepcopy(valid); other['candidate']['label'] = 'baseline'; cases.append(encode(other))
        other = copy.deepcopy(valid); other['schema_version'] = True; cases.append(encode(other))
        cases.append(encode(valid).replace(b'"schema_version": 1', b'"schema_version": 1, "schema_version": 1', 1))
        for raw in cases:
            with self.subTest(raw=raw[:80]):
                self.assertEqual(self.invoke(raw), (2, b'', cli.INVALID_INPUT))

    def test_bounded_read_result_and_determinism(self):
        value = request(ndjson(event('z'), event('a')), ndjson(event('z'), event('a')))
        reordered = request(ndjson(event('a'), event('z')), ndjson(event('a'), event('z')))
        self.assertEqual(self.invoke(value), self.invoke(reordered))
        with patch.object(cli, 'MAX_RESULT_BYTES', 10):
            self.assertEqual(self.invoke(value), (2, b'', cli.INVALID_INPUT))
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

    def test_actual_closed_output_pipe_preserves_fixed_exit74(self):
        process = subprocess.Popen([sys.executable, '-B', str(ENTRY)], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=ROOT)
        try:
            process.stdout.close(); process.stdout = None
            _, err = process.communicate(input=encode(request(ndjson(event()), ndjson(event()))), timeout=10)
            self.assertEqual((process.returncode, err), (74, cli.IO_FAILURE))
        finally:
            if process.poll() is None:
                process.kill(); process.communicate(timeout=5)

    def test_actual_closed_stderr_reader_and_injected_diagnostic_failures(self):
        process = subprocess.Popen([sys.executable, '-B', str(ENTRY)], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=ROOT)
        try:
            process.stderr.close(); process.stderr = None
            out, err = process.communicate(input=b'{"PRIVATE_SECRET":', timeout=10)
            self.assertEqual((process.returncode, out, err), (74, b'', None))
        finally:
            if process.poll() is None:
                process.kill(); process.communicate(timeout=5)
        for phase in ('write', 'flush'):
            class FailedDiagnostic:
                def write(inner, value):
                    if phase == 'write': raise OSError('PRIVATE_SECRET')
                def flush(inner):
                    if phase == 'flush': raise OSError('PRIVATE_SECRET')
            out = io.BytesIO()
            self.assertEqual(cli.main([], stdin=io.BytesIO(b'{'), stdout=out, stderr=FailedDiagnostic()), 74)
            self.assertEqual(out.getvalue(), b'')


if __name__ == '__main__':
    unittest.main()

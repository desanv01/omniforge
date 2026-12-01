"""Actual stdin CLI and bounded synthetic wire-contract tests."""
import copy
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[3]
ENTRY = ROOT / 'infra/detection/compare.py'
SPEC = importlib.util.spec_from_file_location('offline_compare_cli_entry', ENTRY)
cli = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cli)


def wire():
    return {'schema_version': 1,
            'dataset': {'version': 'synthetic-dataset-1', 'split': 'held_out',
                        'events': [{'event_id': key, 'fields': {'message': 'PRIVATE_PAYLOAD'}} for key in ('p', 'n', 'u')],
                        'labels': [{'event_id': key, 'value': label} for key, label in (
                            ('p', 'positive'), ('n', 'negative'), ('u', 'unknown'))]},
            'scope': {'mapping_version': 'mapping-1', 'evaluator_version': 'supplied-v1', 'backend_version': 'synthetic-v1'},
            'baseline': {'rule_version': 'rule-1', 'observations': [
                {'event_id': key, 'matched': matched, 'supported': True, 'complete': True}
                for key, matched in (('p', False), ('n', True), ('u', False))]},
            'candidate': {'rule_version': 'rule-2', 'observations': [
                {'event_id': 'p', 'matched': True, 'supported': True, 'complete': True}]}}


def encode(value):
    return json.dumps(value, ensure_ascii=False).encode('utf-8')


class CliProof(unittest.TestCase):
    def invoke(self, raw, argv=()):
        out, err = io.BytesIO(), io.BytesIO()
        code = cli.main(list(argv), stdin=io.BytesIO(raw), stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def refused(self, raw):
        self.assertEqual(self.invoke(raw), (2, b'', b'offline_compare_invalid_input\n'))

    def test_actual_script_pipe_success_and_failure(self):
        process = subprocess.run([sys.executable, '-B', str(ENTRY)], input=encode(wire()),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, cwd=ROOT)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(process.stderr, b'')
        result = json.loads(process.stdout)
        self.assertEqual(result['schema_version'], 1)
        self.assertEqual(result['baseline']['metrics']['rule_version'], 'rule-1')
        self.assertEqual(result['candidate']['metrics']['rule_version'], 'rule-2')
        self.assertEqual(result['metrics']['tp'], {'baseline': 0, 'candidate': 1, 'delta': 1})
        self.assertEqual(result['metrics']['precision'], {'baseline': 0, 'candidate': 1, 'delta': 1})
        self.assertEqual(result['coverage']['evaluated'], {'baseline': 2, 'candidate': 1, 'delta': -1})
        self.assertEqual(result['population'], {'same_evaluable_population': False, 'common_evaluable_count': 1})
        self.assertNotIn(b'PRIVATE_PAYLOAD', process.stdout)
        self.assertNotIn(b'message', process.stdout)
        process = subprocess.run([sys.executable, '-B', str(ENTRY)], input=b'{"PRIVATE_SECRET":',
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, cwd=ROOT)
        self.assertEqual((process.returncode, process.stdout, process.stderr),
                         (2, b'', b'offline_compare_invalid_input\n'))

    def test_actual_already_closed_output_pipe_keeps_exact_io_exit(self):
        process = subprocess.Popen([sys.executable, '-B', str(ENTRY)], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=ROOT)
        try:
            # Close the only reader BEFORE any valid input arrives. No sleeps or
            # output-size assumptions: the executable necessarily encounters EPIPE.
            process.stdout.close()
            process.stdout = None
            out, err = process.communicate(input=encode(wire()), timeout=10)
            self.assertIsNone(out)
            self.assertEqual(process.returncode, 74)
            self.assertEqual(err, b'offline_compare_io_failure\n')
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate(timeout=5)

    def test_closed_shapes_reject_overrides_and_wrong_types(self):
        values = []
        for path in ((), ('dataset',), ('scope',), ('baseline',), ('candidate',)):
            other = wire()
            obj = other
            for part in path: obj = obj[part]
            obj['PRIVATE_SECRET'] = 'file:///not-an-input'
            values.append(other)
        for side in ('baseline', 'candidate'):
            other = wire(); other[side]['scope'] = dict(other['scope'], backend_version='other')
            values.append(other)  # Per-side context is forbidden, not silently ignored.
            other = wire(); other[side]['dataset'] = {'version': 'different'}
            values.append(other)
        for value in (True, '1', 2, None):
            other = wire(); other['schema_version'] = value; values.append(other)
        other = wire(); del other['candidate']; values.append(other)
        other = wire(); other['dataset']['events'][0]['extra'] = True; values.append(other)
        other = wire(); other['dataset']['labels'][0]['extra'] = True; values.append(other)
        other = wire(); other['candidate']['observations'][0]['matched'] = 1; values.append(other)
        other = wire(); other['candidate']['observations'][0]['complete'] = 'false'; values.append(other)
        other = wire(); other['scope']['backend_version'] = None; values.append(other)
        for value in values:
            with self.subTest(value=value): self.refused(encode(value))

    def test_utf8_duplicate_keys_malformed_json_and_nonfinite_refuse(self):
        for raw in (b'', b'\xff', b'\xef\xbb\xbf{}', b'[]', b'null', b'{}{}', b'{',
                    b'{"PRIVATE_SECRET":NaN}', b'{"x":Infinity}', b'{"x":-Infinity}'):
            with self.subTest(raw=raw): self.refused(raw)
        raw = encode(wire())
        for original, changed in ((b'"schema_version": 1', b'"schema_version": 1, "schema_version": 1'),
                                  (b'"matched": true', b'"matched": true, "matched": false'),
                                  (b'"message": "PRIVATE_PAYLOAD"', b'"message": "PRIVATE_PAYLOAD", "message": "shadow"')):
            self.assertIn(original, raw)
            self.refused(raw.replace(original, changed, 1))

    def test_foreign_duplicate_and_supervision_fields_refuse_without_partial_result(self):
        for key in ('events', 'labels'):
            value = wire(); value['dataset'][key].append(copy.deepcopy(value['dataset'][key][0]))
            self.refused(encode(value))
        value = wire(); value['candidate']['observations'] *= 2; self.refused(encode(value))
        value = wire(); value['candidate']['observations'][0]['event_id'] = 'foreign'; self.refused(encode(value))
        value = wire(); value['dataset']['events'][0]['fields']['label'] = 'PRIVATE_SECRET'; self.refused(encode(value))

    def test_null_unknown_partial_and_empty_denominators_survive_serialization(self):
        value = wire(); value['baseline']['observations'] = []
        value['candidate']['observations'] = [
            {'event_id': 'u', 'matched': None, 'supported': False, 'complete': False}]
        code, out, err = self.invoke(encode(value))
        self.assertEqual((code, err), (0, b''))
        result = json.loads(out)
        self.assertEqual(result['metrics']['precision'], {'baseline': None, 'candidate': None, 'delta': None})
        self.assertEqual(result['coverage']['unknown_labels']['baseline'], 1)
        self.assertEqual(result['coverage']['unsupported']['candidate'], 1)
        self.assertEqual(result['coverage']['incomplete']['candidate'], 3)
        self.assertEqual(result['coverage']['missing_observations']['candidate'], 2)
        self.assertEqual(result['coverage']['evaluated']['candidate'], 0)
        value['dataset']['events'] = []; value['dataset']['labels'] = []; value['candidate']['observations'] = []
        result = json.loads(self.invoke(encode(value))[1])
        self.assertIsNone(result['coverage']['evaluated_fraction']['baseline'])

    def test_keys_and_order_are_deterministic_while_observation_changes_invalidate(self):
        value = wire()
        initial = self.invoke(encode(value))
        reordered = copy.deepcopy(value)
        reordered['dataset']['events'].reverse(); reordered['dataset']['labels'].reverse()
        reordered['baseline']['observations'].reverse()
        self.assertEqual(initial, self.invoke(encode(reordered)))
        value['candidate']['observations'][0]['matched'] = False
        changed = json.loads(self.invoke(encode(value))[1])
        self.assertNotEqual(json.loads(initial[1])['cache_key'], changed['cache_key'])

    def test_read_byte_limit_and_depth_are_enforced_before_unbounded_parse(self):
        class Oversized:
            consumed = 0
            def read(inner, count):
                self.assertLessEqual(count, 65536)
                inner.consumed += count
                return b'x' * count
        stream = Oversized(); out, err = io.BytesIO(), io.BytesIO()
        self.assertEqual(cli.main([], stdin=stream, stdout=out, stderr=err), 2)
        self.assertEqual(stream.consumed, cli.MAX_INPUT_BYTES + 1)
        self.assertEqual(out.getvalue(), b'')
        self.refused(b'[' * (cli.MAX_JSON_DEPTH + 1) + b']' * (cli.MAX_JSON_DEPTH + 1))
        value = wire(); value['dataset']['events'][0]['fields']['message'] = '[' * 100 + '\\"' + ']' * 100
        self.assertEqual(self.invoke(encode(value))[0], 0)  # Quoted brackets are not nesting.
        value['dataset']['events'] *= 334
        self.refused(encode(value))

    def test_split_multibyte_reads_and_supplementary_identity(self):
        value = wire(); value['scope']['mapping_version'] = 'mapping-\U0001f680'
        raw = encode(value)
        class OneByte(io.BytesIO):
            def read(inner, count): return super().read(min(count, 1))
        out, err = io.BytesIO(), io.BytesIO()
        self.assertEqual(cli.main([], stdin=OneByte(raw), stdout=out, stderr=err), 0)
        self.assertEqual(out.getvalue(), self.invoke(raw)[1])
        self.assertEqual(json.loads(out.getvalue())['baseline']['scope']['mapping_version'], 'mapping-\U0001f680')

    def test_input_paths_arguments_and_stream_failures_have_fixed_outputs(self):
        self.assertEqual(self.invoke(b'', argv=['PRIVATE_SECRET.json']), (2, b'', cli.INVALID_INPUT))
        class FailedRead:
            def read(inner, count): raise OSError('PRIVATE_SECRET')
        out, err = io.BytesIO(), io.BytesIO()
        self.assertEqual(cli.main([], stdin=FailedRead(), stdout=out, stderr=err), 74)
        self.assertEqual((out.getvalue(), err.getvalue()), (b'', cli.IO_FAILURE))


if __name__ == '__main__':
    unittest.main()

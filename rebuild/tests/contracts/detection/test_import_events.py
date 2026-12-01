"""Actual offline command over supplied synthetic NDJSON only."""
import base64
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[3]
ENTRY = ROOT / 'infra/detection/import_events.py'
SPEC = importlib.util.spec_from_file_location('offline_event_import_entry', ENTRY)
cli = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cli)


def record(**changes):
    value = {'schema_version': 1, 'source_id': 'synthetic-source', 'event_id': 'event-1',
             'mapping_version': 'mapping-1', 'event_timestamp': '2026-12-01T14:00:00+08:00',
             'ingest_timestamp': '2026-12-01T06:01:00Z',
             'original_base64': base64.b64encode(b'\xff\x00PRIVATE_PAYLOAD\r\n').decode('ascii')}
    value.update(changes)
    return value


def line(value):
    return json.dumps(value, ensure_ascii=False).encode('utf-8')


def ndjson(*values):
    return b'\n'.join(line(value) for value in values) + b'\n'


class ImportProof(unittest.TestCase):
    def invoke(self, raw, argv=()):
        out, err = io.BytesIO(), io.BytesIO()
        code = cli.main(list(argv), stdin=io.BytesIO(raw), stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def malformed(self, raw):
        code, out, err = self.invoke(raw)
        self.assertEqual((code, err), (0, b''))
        result = json.loads(out)
        self.assertEqual(result['counts'], {'accepted': 0, 'exact_duplicate': 0, 'conflict': 0, 'malformed': 1})
        self.assertEqual(result['receipts'], [])
        self.assertNotIn(b'PRIVATE', out)

    def test_actual_command_preserves_bytes_and_normalizes_separate_times(self):
        value = record()
        process = subprocess.run([sys.executable, '-B', str(ENTRY)], input=ndjson(value),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, cwd=ROOT)
        self.assertEqual((process.returncode, process.stderr), (0, b''))
        result = json.loads(process.stdout)
        self.assertEqual(result['schema_version'], 1)
        self.assertEqual(result['counts'], {'accepted': 1, 'exact_duplicate': 0, 'conflict': 0, 'malformed': 0})
        receipt = result['receipts'][0]
        original = base64.b64decode(receipt['original_base64'], validate=True)
        self.assertEqual(original, b'\xff\x00PRIVATE_PAYLOAD\r\n')
        self.assertEqual(receipt['sha256'], hashlib.sha256(original).hexdigest())
        self.assertEqual(receipt['event_time'], {'original': value['event_timestamp'], 'offset': '+08:00',
            'utc': '2026-12-01T06:00:00Z', 'provenance': 'supplied'})
        self.assertEqual(receipt['ingest_time']['utc'], value['ingest_timestamp'])
        self.assertEqual(receipt['identity'], cli._record(line(value)).identity)
        self.assertEqual(receipt['byte_count'], len(original))

    def test_exact_duplicates_are_validated_provenance_not_wire_spelling(self):
        first = record()
        # Whitespace/key order/CRLF spelling does not create a distinct receipt.
        raw = line(first) + b'\r\n' + json.dumps(first, sort_keys=True).encode() + b'\n'
        result = json.loads(self.invoke(raw)[1])
        self.assertEqual(result['counts']['accepted'], 1)
        self.assertEqual(result['counts']['exact_duplicate'], 1)
        self.assertEqual(result['records'], [{'line': 1, 'disposition': 'accepted'},
                                             {'line': 2, 'disposition': 'exact_duplicate'}])
        self.assertEqual(len(result['receipts']), 1)
        self.assertEqual(self.invoke(raw), self.invoke(raw))

    def test_conflicts_mark_entire_group_and_select_no_first_winner(self):
        first = record()
        for changes in ({'original_base64': 'eA=='}, {'mapping_version': 'mapping-2'},
                        {'event_timestamp': None}, {'ingest_timestamp': '2026-12-01T06:01:01Z'},
                        {'event_timestamp': '2026-12-01T06:00:00Z'}):
            with self.subTest(changes=changes):
                other = dict(first, **changes)
                result = json.loads(self.invoke(ndjson(first, first, other))[1])
                self.assertEqual(result['counts'], {'accepted': 0, 'exact_duplicate': 0, 'conflict': 3, 'malformed': 0})
                self.assertEqual(result['receipts'], [])
                self.assertTrue(all(item['disposition'] == 'conflict' for item in result['records']))
        distinct = record(source_id='other-source')
        result = json.loads(self.invoke(ndjson(first, distinct))[1])
        self.assertEqual(result['counts']['accepted'], 2)
        reordered = json.loads(self.invoke(ndjson(distinct, first))[1])
        self.assertEqual(result['receipts'], reordered['receipts'])

    def test_malformed_lines_have_fixed_dispositions_among_valid_records(self):
        raw = ndjson(record()) + b'{"PRIVATE_SECRET":\n\xff\n\n'
        code, out, err = self.invoke(raw)
        self.assertEqual((code, err), (0, b''))
        result = json.loads(out)
        self.assertEqual(result['record_count'], 4)
        self.assertEqual(result['counts']['malformed'], 3)
        self.assertEqual(result['counts']['accepted'], 1)
        self.assertNotIn(b'PRIVATE_SECRET', out)
        self.assertEqual([item['disposition'] for item in result['records']], ['accepted'] + ['malformed'] * 3)
        self.malformed(b'\xef\xbb\xbf' + line(record()))
        self.malformed(line(record())[:-1])
        self.malformed(b'[{"PRIVATE_SECRET":NaN}]')
        self.malformed(b'[' * 5 + b']' * 5)

    def test_closed_shapes_base64_and_wrong_types_are_refused_per_record(self):
        cases = [dict(record(), extra='PRIVATE_SECRET'), dict(record(), schema_version=True),
                 dict(record(), original_base64=None), dict(record(), event_id=True),
                 dict(record(), event_timestamp='PRIVATE_TIME'), dict(record(), ingest_timestamp=None)]
        missing = record(); del missing['mapping_version']; cases.append(missing)
        for value in ('', '!!!!', 'Zg', 'Zh==', 'Zg===', 'Zg==\n', 'Zg--', 'é'):
            cases.append(dict(record(), original_base64=value))
        for value in cases:
            with self.subTest(value=value): self.malformed(line(value))
        self.malformed(line(record()).replace(b'"schema_version": 1', b'"schema_version": 1, "schema_version": 1'))

    def test_unknown_event_time_and_supplementary_identity_are_preserved(self):
        value = record(event_timestamp=None, event_id='event-\U0001f680')
        result = json.loads(self.invoke(ndjson(value))[1])
        self.assertEqual(result['receipts'][0]['event_time'], {'original': None, 'offset': None, 'utc': None, 'provenance': 'unknown'})
        self.assertEqual(result['receipts'][0]['event_id'], value['event_id'])
        self.assertEqual(result['receipts'][0]['ingest_time']['provenance'], 'supplied')

    def test_global_bounds_refuse_entire_output_before_publication(self):
        for raw in (b'', b'{}\n' * (cli.MAX_RECORDS + 1), b'x' * (cli.MAX_RECORD_BYTES + 1)):
            self.assertEqual(self.invoke(raw), (2, b'', cli.INVALID_INPUT))
        class Infinite:
            consumed = 0
            def read(inner, count):
                self.assertLessEqual(count, 65536)
                inner.consumed += count
                return b'x' * count
        stream = Infinite(); out, err = io.BytesIO(), io.BytesIO()
        self.assertEqual(cli.main([], stdin=stream, stdout=out, stderr=err), 2)
        self.assertEqual(stream.consumed, cli.MAX_INPUT_BYTES + 1)
        self.assertEqual(out.getvalue(), b'')
        with patch.object(cli, 'MAX_RESULT_BYTES', 10):
            self.assertEqual(self.invoke(ndjson(record())), (2, b'', cli.INVALID_INPUT))
        maximum = record(original_base64=base64.b64encode(b'x' * cli.MAX_ORIGINAL_BYTES).decode())
        self.assertEqual(json.loads(self.invoke(ndjson(maximum))[1])['counts']['accepted'], 1)
        maximum['original_base64'] = base64.b64encode(b'x' * (cli.MAX_ORIGINAL_BYTES + 1)).decode()
        self.malformed(line(maximum))

    def test_actual_closed_pipe_and_global_refusal_are_safe(self):
        process = subprocess.Popen([sys.executable, '-B', str(ENTRY)], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=ROOT)
        try:
            process.stdout.close(); process.stdout = None
            _, err = process.communicate(input=ndjson(record()), timeout=10)
            self.assertEqual((process.returncode, err), (74, cli.IO_FAILURE))
        finally:
            if process.poll() is None:
                process.kill(); process.communicate(timeout=5)
        process = subprocess.run([sys.executable, '-B', str(ENTRY), 'PRIVATE_INPUT_PATH'], input=b'',
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, cwd=ROOT)
        self.assertEqual((process.returncode, process.stdout, process.stderr), (2, b'', cli.INVALID_INPUT))


if __name__ == '__main__':
    unittest.main()

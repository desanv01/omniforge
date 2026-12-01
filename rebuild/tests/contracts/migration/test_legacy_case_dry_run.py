"""Actual stdin command and bounded synthetic export envelope proof."""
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


ROOT = Path(__file__).resolve().parents[3]
ENTRY = ROOT / 'infra/migration/legacy_case_dry_run.py'
SPEC = importlib.util.spec_from_file_location('legacy_case_dry_run_entry', ENTRY)
cli = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cli)


def original(**changes):
    value = {'id': '42', 'title': 'SYNTHETIC_PRIVATE_TITLE', 'question': 'SYNTHETIC_PRIVATE_OBJECTIVE',
             'created_at': '2026-10-23T09:10:11+08:00', 'finding_id': '9', 'runs': [],
             'scope': {'value': 'SYNTHETIC_PRIVATE_CONTENT'}}
    value.update(changes)
    return json.dumps(value).encode()


def envelope(raw=None):
    return {'source_system': 'synthetic-installation', 'source_id': '42',
            'created_at': '2026-10-23T01:10:11Z',
            'original_base64': base64.b64encode(original() if raw is None else raw).decode()}


def request():
    return {'schema_version': 1, 'kind': 'legacy_defensive_case_projection_dry_run',
            'cases': [envelope()]}


def encode(value):
    return json.dumps(value).encode()


class LegacyCaseDryRunTests(unittest.TestCase):
    def invoke(self, raw, argv=()):
        out, err = io.BytesIO(), io.BytesIO()
        code = cli.main(list(argv), stdin=io.BytesIO(raw), stdout=out, stderr=err)
        return code, out.getvalue(), err.getvalue()

    def refuses(self, raw):
        self.assertEqual(self.invoke(raw), (2, b'', cli.INVALID_INPUT))

    def test_actual_command_success_summary_and_malformed_request(self):
        result = subprocess.run([sys.executable, '-B', str(ENTRY)], input=encode(request()),
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, cwd=ROOT)
        self.assertEqual((result.returncode, result.stderr), (0, b''))
        summary = json.loads(result.stdout)
        row = summary['cases'][0]
        self.assertEqual(row['original_sha256'], hashlib.sha256(original()).hexdigest())
        self.assertEqual(row['original_bytes'], len(original()))
        self.assertEqual(row['unmapped_fields'], ['finding_id', 'runs', 'scope'])
        self.assertFalse(row['complete'])
        self.assertEqual(summary['archive'], 'not_written')
        for private in (b'SYNTHETIC_PRIVATE_TITLE', b'SYNTHETIC_PRIVATE_OBJECTIVE', b'SYNTHETIC_PRIVATE_CONTENT',
                        request()['cases'][0]['original_base64'].encode()):
            self.assertNotIn(private, result.stdout)
        result = subprocess.run([sys.executable, '-B', str(ENTRY)], input=b'{"SYNTHETIC_PRIVATE":',
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, cwd=ROOT)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b'', cli.INVALID_INPUT))

    def test_source_duplicates_and_deterministic_order(self):
        wire = request()
        wire['cases'].append(copy.deepcopy(wire['cases'][0]))
        self.refuses(encode(wire))
        wire['cases'][1] = envelope(original(title='Changed'))
        self.refuses(encode(wire))
        wire['cases'][1]['source_system'] = 'other-installation'
        first = self.invoke(encode(wire))
        wire['cases'].reverse()
        self.assertEqual(self.invoke(encode(wire)), first)
        self.assertEqual(len(json.loads(first[1])['cases']), 2)

    def test_closed_shapes_versions_and_identifiers(self):
        for value in (True, '1', 2, None):
            wire = request(); wire['schema_version'] = value
            self.refuses(encode(wire))
        wire = request(); wire['path'] = 'SYNTHETIC_PRIVATE_PATH'; self.refuses(encode(wire))
        wire = request(); wire['cases'][0]['path'] = 'SYNTHETIC_PRIVATE_PATH'; self.refuses(encode(wire))
        wire = request(); wire['cases'][0]['source_id'] = '43'; self.refuses(encode(wire))
        wire = request(); wire['cases'][0]['created_at'] = '2026-10-23T01:10:12Z'; self.refuses(encode(wire))
        wire = request(); wire['kind'] = 'import'; self.refuses(encode(wire))

    def test_canonical_base64_and_target_storage_text(self):
        for value in ('!!!!', 'eA===', 'Zh==', 'Zg==\n', 'é', ''):
            wire = request(); wire['cases'][0]['original_base64'] = value
            self.refuses(encode(wire))
        for field in ('title', 'question'):
            wire = request(); wire['cases'] = [envelope(original(**{field: 'synthetic\x00text'}))]
            self.refuses(encode(wire))
        wire = request(); wire['cases'] = [envelope(original(**{'bad\x00field': 1}))]
        self.refuses(encode(wire))

    def test_duplicate_fields_encoding_and_bounded_batch(self):
        for raw in (b'\xff', b'\xef\xbb\xbf{}', b'[]', b'null', b'{}{}',
                    b'{"schema_version":1,"schema_version":1}', b'{"x":NaN}',
                    b'[' * 9 + b']' * 9):
            self.refuses(raw)
        wire = request(); wire['cases'] = [envelope(b'{"id":"42","id":"42"}')]
        self.refuses(encode(wire))
        wire = request(); wire['cases'] = []; self.refuses(encode(wire))
        wire['cases'] = [envelope()] * (cli.MAX_CASES + 1); self.refuses(encode(wire))
        wire = request(); wire['cases'] = [envelope(b' ' * (cli.legacy_case.MAX_EXPORT_BYTES + 1))]
        self.refuses(encode(wire))

    def test_read_and_output_limits_without_partial_success(self):
        class ExcessInput:
            consumed = 0
            def read(inner, count):
                self.assertLessEqual(count, 65536)
                inner.consumed += count
                return b'x' * count
        stream = ExcessInput(); out, err = io.BytesIO(), io.BytesIO()
        self.assertEqual(cli.main([], stdin=stream, stdout=out, stderr=err), 2)
        self.assertEqual(stream.consumed, cli.MAX_INPUT_BYTES + 1)
        self.assertEqual((out.getvalue(), err.getvalue()), (b'', cli.INVALID_INPUT))
        self.assertLess(len(self.invoke(encode(request()))[1]), cli.MAX_OUTPUT_BYTES)
        wire = request()
        # Distinct valid envelopes cross the aggregate original-byte limit.
        large = original(extra='x' * 60000)
        wire['cases'] = [dict(envelope(large), source_system='install-' + str(index)) for index in range(16)]
        # This first batch stays below 1 MiB and exercises the nontrivial bound.
        self.assertEqual(self.invoke(encode(wire))[0], 0)
        large = original(a='x' * 60000, b='x' * 60000)
        wire['cases'] = [dict(envelope(large), source_system='install-' + str(index)) for index in range(10)]
        self.refuses(encode(wire))

    def test_fixed_arguments_and_stream_failures(self):
        self.assertEqual(self.invoke(b'', ('SYNTHETIC_PRIVATE_PATH',)), (2, b'', cli.INVALID_INPUT))
        class FailedRead:
            def read(self, count):
                raise OSError('SYNTHETIC_PRIVATE_ERROR')
        out, err = io.BytesIO(), io.BytesIO()
        self.assertEqual(cli.main([], stdin=FailedRead(), stdout=out, stderr=err), 74)
        self.assertEqual((out.getvalue(), err.getvalue()), (b'', cli.IO_FAILURE))

    def test_actual_closed_output_pipe_has_fixed_exit(self):
        proc = subprocess.Popen([sys.executable, '-B', str(ENTRY)], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=ROOT)
        try:
            proc.stdout.close()
            proc.stdout = None
            out, err = proc.communicate(encode(request()), timeout=10)
            self.assertIsNone(out)
            self.assertEqual((proc.returncode, err), (74, cli.IO_FAILURE))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate(timeout=5)


if __name__ == '__main__':
    unittest.main()

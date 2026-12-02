"""Real command pipes with hand-built inert PE bytes; no native execution."""
from dataclasses import asdict
import io
import json
import os
from pathlib import Path
from struct import pack_into
import subprocess
import sys
import unittest

from infra.native import pe_inventory_cli as cli
from packages.contracts.native import pe_sections

ROOT = Path(__file__).resolve().parents[3]
ENTRY = ROOT / 'infra/native/pe_inventory_cli.py'


def fixture(plus=False):
    value = bytearray(1024)
    value[:2] = b'MZ'
    pack_into('<I', value, 0x3C, 128)
    value[128:132] = b'PE\0\0'
    optional_size = 240 if plus else 224
    pack_into('<HHIIIHH', value, 132, 0x8664 if plus else 0x14C, 1, 0, 0, 0, optional_size, 2)
    pack_into('<H', value, 152, 0x20B if plus else 0x10B)
    pack_into('<II', value, 152 + 32, 4096, 512)
    pack_into('<II', value, 152 + 56, 8192, 512)
    pack_into('<I', value, 152 + (108 if plus else 92), 16)
    table = 152 + optional_size
    value[table:table + 8] = b'PRIVATE!'
    pack_into('<IIII', value, table + 8, 64, 4096, 512, 512)
    return bytes(value)


def invoke(raw, argv=(), **streams):
    out, err = io.BytesIO(), io.BytesIO()
    args = dict(stdin=io.BytesIO(raw), stdout=out, stderr=err)
    args.update(streams)
    status = cli.main(argv, **args)
    return status, out.getvalue(), err.getvalue()


class PeCliTests(unittest.TestCase):
    def test_actual_binary_pipe_both_formats_matches_shipped_inventory(self):
        for plus in (False, True):
            raw = fixture(plus)
            process = subprocess.run([sys.executable, '-B', str(ENTRY)], input=raw,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10, cwd=ROOT)
            self.assertEqual((process.returncode, process.stderr), (0, b''))
            self.assertEqual(process.stdout, invoke(raw)[1])
            result = json.loads(process.stdout)
            self.assertEqual(result['inventory'], json.loads(json.dumps(asdict(pe_sections.inventory(raw)))))
            self.assertEqual(result['execution'], 'not_performed')
            self.assertEqual(result['authenticity'], 'unverified')
            self.assertNotIn(b'PRIVATE', process.stdout)

    def test_bad_input_and_paths_fixed_no_partial_result(self):
        for raw in (b'', b'PRIVATE_BAD_BYTES', fixture()[:500]):
            self.assertEqual(invoke(raw), (2, b'', cli.INVALID))
        self.assertEqual(invoke(fixture(), ('some-path',)), (2, b'', cli.INVALID))
        self.assertEqual(invoke(bytes(cli.MAX_INPUT_BYTES + 1)), (2, b'', cli.INVALID))
        class BadRead:
            def read(self, size):
                return b'x' * (size + 1)
        self.assertEqual(invoke(b'', stdin=BadRead()), (2, b'', cli.INVALID))

    def test_exact_size_cap_and_fragmented_binary_reads(self):
        raw = fixture() + bytes(cli.MAX_INPUT_BYTES - len(fixture()))
        self.assertEqual(invoke(raw)[0], 0)  # Overlay retained under shipped semantics.
        class Fragmented:
            def __init__(self, data):
                self.stream = io.BytesIO(data)
            def read(self, size):
                return self.stream.read(min(size, 7))
        self.assertEqual(invoke(fixture(), stdin=Fragmented(fixture())), invoke(fixture()))

    def test_short_zero_and_closed_stream_output_and_input(self):
        class Short(io.BytesIO):
            def write(self, data):
                return super().write(data[:3])
        short = Short()
        self.assertEqual(invoke(fixture(), stdout=short)[0], 0)
        self.assertEqual(short.getvalue(), cli.report(fixture()))
        class Zero:
            def write(self, data):
                return 0
        self.assertEqual(invoke(fixture(), stdout=Zero()), (74, b'', cli.IO_FAILURE))
        closed = io.BytesIO()
        closed.close()
        self.assertEqual(invoke(fixture(), stdout=closed), (74, b'', cli.IO_FAILURE))
        self.assertEqual(invoke(b'', stdin=closed), (74, b'', cli.IO_FAILURE))
        self.assertEqual(invoke(b'', stderr=closed), (74, b'', b''))

    def test_real_already_closed_stdout_and_stderr_pipes_exit74(self):
        for target in ('stdout', 'stderr'):
            reader, writer = os.pipe()
            os.close(reader)
            try:
                args = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                args[target] = writer
                process = subprocess.run([sys.executable, '-B', str(ENTRY)],
                                         input=fixture() if target == 'stdout' else b'bad',
                                         timeout=10, cwd=ROOT, **args)
            finally:
                os.close(writer)
            self.assertEqual(process.returncode, 74)
            if target == 'stdout':
                self.assertEqual(process.stderr, cli.IO_FAILURE)
            else:
                self.assertEqual(process.stdout, b'')


if __name__ == '__main__':
    unittest.main()

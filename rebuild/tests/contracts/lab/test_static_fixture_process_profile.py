"""Pure byte streams only: no subprocess, native API, fixture file or network."""
from dataclasses import FrozenInstanceError
import hashlib
import io
import struct
import unittest
from unittest.mock import patch

from infra.lab import static_fixture_process_profile as p
from infra.native.pe_inventory_cli import report
from infra.lab.static_fixture_lab import fixture_bytes


class Fragmented(io.BytesIO):
    def read(self, size): return super().read(min(size, 3))
    def write(self, raw): return super().write(raw[:5])


class ProfileTests(unittest.TestCase):
    def invoke(self, raw, *, source=None, output=None):
        stdin = io.BytesIO(raw) if source is None else source
        stdout = io.BytesIO() if output is None else output
        stderr = io.BytesIO()
        status = p.main([p.OPT_IN], stdin=stdin, stdout=stdout, stderr=stderr)
        return status, stdout, stderr

    def test_fixed_request_and_immutable_response_matches_shipped_parser(self):
        frame = p.request_frame()
        self.assertEqual(len(frame), p.HEADER_BYTES + 1024)
        self.assertEqual(frame[:8], p.REQUEST_MAGIC)
        self.assertEqual(frame[12:44].hex(), p.FIXTURE_SHA256)
        response = p.receive(io.BytesIO(frame), enabled=True)
        self.assertEqual(response.metadata, report(fixture_bytes()))
        self.assertEqual(response.metadata_bytes, len(response.metadata))
        self.assertLessEqual(response.metadata_bytes, p.MAX_METADATA_BYTES)
        self.assertEqual(response.metadata_sha256, hashlib.sha256(response.metadata).hexdigest())
        self.assertEqual(response.frame[:8], p.RESPONSE_MAGIC)
        self.assertEqual(struct.unpack('>I', response.frame[8:12])[0], response.metadata_bytes)
        self.assertEqual(response.frame[12:44].hex(), response.metadata_sha256)
        self.assertEqual(response.frame[44:], response.metadata)
        with self.assertRaises(FrozenInstanceError): response.metadata = b'changed'
        self.assertEqual(response.native_ownership, 'unqualified')

    def test_default_and_dynamic_selection_refuse_without_stream_access(self):
        class Untouched:
            def __getattribute__(self, name): raise AssertionError('stream accessed')
        for argv in ([], (), [p.OPT_IN, 'path.exe'], ['--fixture', 'x'], [True], [p.OPT_IN]*2):
            self.assertEqual(p.main(argv, stdin=Untouched(), stdout=Untouched(), stderr=Untouched()), 2)
        for enabled in (False, 1, 'yes', None):
            with self.assertRaises(p.ProfileError): p.receive(Untouched(), enabled=enabled)

    def test_short_read_and_write_streams_exact_eof_and_borrowed_lifetime(self):
        source, output = Fragmented(p.request_frame()), Fragmented()
        status, out, err = self.invoke(b'', source=source, output=output)
        self.assertEqual((status, err.getvalue()), (0, b''))
        self.assertEqual(out.getvalue(), p.receive(io.BytesIO(p.request_frame()), enabled=True).frame)
        self.assertFalse(source.closed); self.assertFalse(out.closed); self.assertFalse(err.closed)

    def test_header_size_digest_and_fixed_body_refusals_before_parser(self):
        good = p.request_frame()
        malformed = [b'', good[:43], good[:-1], b'OTHERREQ'+good[8:],
            good[:8]+struct.pack('>I', 0xffffffff)+good[12:],
            good[:12]+bytes(32)+good[44:], good[:-1]+b'x', good+b'\x00', good+good]
        for raw in malformed:
            with self.subTest(size=len(raw)), patch.object(p, 'report', side_effect=AssertionError('not admitted')):
                status, out, err = self.invoke(raw)
            self.assertEqual((status, out.getvalue(), err.getvalue()), (2, b'', p.REFUSED))

    def test_delayed_trailing_byte_refused_before_any_response_or_parser(self):
        class Late:
            def __init__(self): self.original = io.BytesIO(p.request_frame()); self.probes = 0
            def read(self, size):
                raw = self.original.read(size)
                if raw: return raw
                self.probes += 1
                return b'x'  # Models a byte arriving before producer closes its pipe.
        source = Late()
        with patch.object(p, 'report', side_effect=AssertionError('no parse')):
            status, out, err = self.invoke(b'', source=source)
        self.assertEqual((status, out.getvalue(), err.getvalue()), (2, b'', p.REFUSED))
        self.assertEqual(source.probes, 1)

    def test_bad_read_types_oversupply_and_errors_fixed_without_payload(self):
        for result in (None, bytearray(b'x'), 'private', bytes(45)):
            class Bad:
                def read(self, size): return result
            status, out, err = self.invoke(b'', source=Bad())
            self.assertEqual((status, out.getvalue(), err.getvalue()), (2, b'', p.REFUSED))
        class Broken:
            def read(self, size): raise OSError('PRIVATE_SOURCE')
        status, out, err = self.invoke(b'', source=Broken())
        self.assertEqual((status, out.getvalue(), err.getvalue()), (74, b'', p.IO_FAILED))

    def test_partial_output_flush_and_zero_write_never_success(self):
        class Broken(io.BytesIO):
            def write(self, raw):
                if self.tell(): raise OSError('PRIVATE_WRITE')
                return super().write(raw[:7])
        status, out, err = self.invoke(p.request_frame(), output=Broken())
        self.assertEqual((status, len(out.getvalue()), err.getvalue()), (74, 7, p.IO_FAILED))
        class BadFlush(io.BytesIO):
            def flush(self): raise OSError('PRIVATE_FLUSH')
        status, out, err = self.invoke(p.request_frame(), output=BadFlush())
        self.assertEqual((status, err.getvalue()), (74, p.IO_FAILED))
        class Zero(io.BytesIO):
            def write(self, raw): return 0
        status, out, err = self.invoke(p.request_frame(), output=Zero())
        self.assertEqual((status, out.getvalue(), err.getvalue()), (74, b'', p.IO_FAILED))

    def test_interruption_propagates_and_diagnostic_failure_stays_failed(self):
        class Interrupt:
            def read(self, size): raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt): self.invoke(b'', source=Interrupt())
        class BadError:
            def write(self, raw): raise OSError('PRIVATE_ERROR')
        out = io.BytesIO()
        self.assertEqual(p.main([p.OPT_IN], stdin=io.BytesIO(b''), stdout=out, stderr=BadError()), 74)
        self.assertEqual(out.getvalue(), b'')


if __name__ == '__main__': unittest.main()

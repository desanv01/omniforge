"""Synthetic supplied-stream production and shipped receiver interoperability."""
from dataclasses import FrozenInstanceError, replace
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import traceback
import unittest
from unittest.mock import patch

from infra.backup import verify_bundle as receiver, write_bundle as writer
from packages.contracts.backup import manifest as backup
from packages.contracts.evidence.models import Provenance


ROOT = Path(__file__).resolve().parents[3]
REAL_TEMPORARY_FILE = tempfile.TemporaryFile


def fixture(large=False):
    contents = {"database": b"SYNTHETIC_DUMP\x00\xff", "artifact": b"\x00\xff\r\n\x1a\x80", "empty": b""}
    if large:
        contents["artifact"] = b"z" * (2 * backup.MAX_CHUNK_BYTES + 7)
    members = tuple(backup.BackupMember(name, "database_dump" if name == "database" else "artifact",
                                        name, len(data), hashlib.sha256(data).hexdigest())
                    for name, data in contents.items())
    manifest = backup.build_manifest(backup_id="synthetic", snapshot_id="snapshot",
        provenance=Provenance(source_system="synthetic", source_entity="backup", source_id="fixture",
                              migration_version="v1"), members=members)
    streams = tuple(backup.SuppliedStream(name, tuple(data[offset:offset + backup.MAX_CHUNK_BYTES]
                    for offset in range(0, len(data), backup.MAX_CHUNK_BYTES)))
                    for name, data in reversed(tuple(contents.items())))
    return manifest, streams, contents


class CountingSink(io.BytesIO):
    writes = 0

    def write(self, value):
        self.writes += 1
        return super().write(value)


class ObservedTemporary:
    """Real private temporary fixture, with bounded instrumentation/fault injection."""
    def __init__(self, *, fail=None):
        self.actual = REAL_TEMPORARY_FILE(mode="w+b")
        self.fail = fail
        self.write_sizes = []
        self.read_sizes = []
        self.closed_before_sink = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.actual.close()
        if self.fail == "close":
            raise OSError("PRIVATE_STAGING_FAILURE")

    def write(self, value):
        if self.fail == "write":
            raise OSError("PRIVATE_STAGING_FAILURE")
        self.write_sizes.append(len(value))
        return self.actual.write(value)

    def flush(self):
        if self.fail == "flush":
            raise OSError("PRIVATE_STAGING_FAILURE")
        self.actual.flush()

    def seek(self, offset):
        if self.fail == "seek":
            raise OSError("PRIVATE_STAGING_FAILURE")
        return self.actual.seek(offset)

    def read(self, size):
        self.read_sizes.append(size)
        if self.fail == "read":
            raise OSError("PRIVATE_STAGING_FAILURE")
        data = self.actual.read(size)
        if self.fail == "truncate":
            return data[:-1]
        if self.fail == "corrupt":
            return b"!" + data[1:]
        return data


class WriteBundleTests(unittest.TestCase):
    def refuses(self, code, manifest, streams, sink=None):
        sink = CountingSink() if sink is None else sink
        with self.assertRaises(writer.BackupBundleWriteError) as caught:
            writer.write_bundle(manifest, streams, sink)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), writer.MESSAGES[code])
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertNotIn("PRIVATE_", "".join(traceback.format_exception(caught.exception)))
        self.assertEqual((sink.writes, sink.getvalue()), (0, b""))
        self.assertFalse(sink.closed)

    def test_binary_empty_unordered_deterministic_wire_and_existing_verifier(self):
        manifest, streams, contents = fixture()
        sink = io.BytesIO()
        receipt = writer.write_bundle(manifest, streams, sink)
        data = sink.getvalue()
        expected_header = receiver._canonical({"schema_version": 1, "kind": "backup_integrity_bundle",
                                               "manifest": manifest.metadata()}) + b"\n"
        self.assertEqual(data, expected_header + b"".join(contents[m.member_id] for m in manifest.members))
        self.assertEqual(receiver.verify_bundle(io.BytesIO(data)), receipt.metadata())
        self.assertEqual(receipt.verified_members, 3)
        self.assertFalse(sink.closed)
        reordered = io.BytesIO()
        self.assertEqual(writer.write_bundle(manifest, streams[::-1], reordered), receipt)
        self.assertEqual(reordered.getvalue(), data)
        with self.assertRaises(FrozenInstanceError):
            receipt.verified_bytes = 0
        for field in ("snapshot_consistency", "credentials", "restore"):
            self.assertEqual(receipt.metadata()[field], "unverified")

    def test_actual_shipped_receiver_command_accepts_writer_binary_bundle(self):
        manifest, streams, _ = fixture()
        sink = io.BytesIO()
        receipt = writer.write_bundle(manifest, streams, sink)
        child = subprocess.run([sys.executable, "-B", "-m", "infra.backup.verify_bundle"],
                               input=sink.getvalue(), capture_output=True, cwd=ROOT, timeout=15)
        self.assertEqual((child.returncode, child.stderr), (0, b""))
        self.assertEqual(json.loads(child.stdout), receipt.metadata())

    def test_metadata_and_stream_sets_refuse_before_consumption_or_sink_writes(self):
        manifest, streams, _ = fixture()
        def untouched():
            raise AssertionError("PRIVATE_ITERATOR_MUST_NOT_RUN")
            yield b""
        for supplied in ((), streams + (backup.SuppliedStream("foreign", untouched()),),
                         streams + (streams[0],), [*streams], (None,)):
            self.refuses("invalid_input", manifest, supplied)
        for bad in (None, replace(manifest, manifest_sha256="0" * 64),
                    replace(manifest, schema_version=True), replace(manifest, members=manifest.members * 22)):
            with patch.object(writer.tempfile, "TemporaryFile", side_effect=AssertionError("No staging admitted")):
                self.refuses("invalid_input", bad, streams)
        declared = tuple(backup.SuppliedStream(item.member_id, untouched()) for item in streams)
        self.refuses("invalid_input", manifest, declared[:-1])

    def test_invalid_content_chunk_types_sizes_counts_and_iterator_errors(self):
        manifest, streams, _ = fixture()
        for chunks in ((b"wrong",), (b"",), (bytearray(b"x"),),
                       (b"x" * (backup.MAX_CHUNK_BYTES + 1),), (b"" for _ in range(4097))):
            changed = tuple(backup.SuppliedStream(item.member_id, chunks) if item.member_id == "database"
                            else item for item in streams)
            self.refuses("invalid_input", manifest, changed)
        for public in (False, True):
            error = OSError("PRIVATE_ITERATOR_FAILURE")
            if public:
                error = writer.BackupBundleWriteError("sink_failure")
                error.args = ("PRIVATE_ITERATOR_FAILURE",)
            def broken():
                raise error
                yield b""
            changed = tuple(backup.SuppliedStream(item.member_id, broken()) if item.member_id == "database"
                            else item for item in streams)
            self.refuses("invalid_input", manifest, changed)

    def test_real_staging_caps_readback_close_precede_external_emission(self):
        manifest, streams, contents = fixture(large=True)
        temporary = ObservedTemporary()
        class SettledSink(CountingSink):
            def write(inner, value):
                self.assertTrue(temporary.actual.closed)
                self.assertEqual(sum(temporary.write_sizes), sum(map(len, contents.values())))
                return super().write(value)
        sink = SettledSink()
        with patch.object(writer.tempfile, "TemporaryFile", return_value=temporary):
            receipt = writer.write_bundle(manifest, streams, sink)
        self.assertTrue(temporary.actual.closed)
        self.assertLessEqual(max(temporary.write_sizes), backup.MAX_CHUNK_BYTES)
        self.assertLessEqual(sum(temporary.write_sizes), backup.MAX_TOTAL_BYTES)
        self.assertEqual(temporary.read_sizes, [receipt.verified_bytes + 1])
        self.assertEqual(receiver.verify_bundle(io.BytesIO(sink.getvalue())), receipt.metadata())

    def test_staging_creation_write_flush_seek_read_corruption_and_close_fail_without_output(self):
        manifest, streams, _ = fixture()
        with patch.object(writer.tempfile, "TemporaryFile", side_effect=OSError("PRIVATE_CREATION_FAILURE")):
            self.refuses("staging_failure", manifest, streams)
        for phase in ("write", "flush", "seek", "read", "truncate", "corrupt", "close"):
            temporary = ObservedTemporary(fail=phase)
            with self.subTest(phase=phase), patch.object(writer.tempfile, "TemporaryFile", return_value=temporary):
                self.refuses("staging_failure", manifest, streams)
            self.assertTrue(temporary.actual.closed)

    def test_declared_and_actual_caps_prevent_excess_staging(self):
        manifest, streams, _ = fixture()
        oversized = replace(manifest, members=(replace(manifest.members[0], bytes=backup.MAX_MEMBER_BYTES + 1),))
        self.refuses("invalid_input", oversized, streams)
        excessive = replace(manifest, members=tuple(backup.BackupMember(str(i), "database_dump" if i == 0 else "artifact",
                            str(i), backup.MAX_MEMBER_BYTES, "0" * 64) for i in range(3)))
        self.refuses("invalid_input", excessive, streams)
        temporary = ObservedTemporary()
        bad_streams = tuple(backup.SuppliedStream(item.member_id, (b"z" * 100,)) if item.member_id == "artifact"
                            else item for item in streams)
        with patch.object(writer.tempfile, "TemporaryFile", return_value=temporary):
            self.refuses("invalid_input", manifest, bad_streams)
        self.assertEqual(sum(temporary.write_sizes), 0)
        self.assertTrue(temporary.actual.closed)

    def test_sink_partial_writes_flush_failures_and_caller_ownership(self):
        manifest, streams, _ = fixture()
        class Partial(io.BytesIO):
            def write(self, value):
                return super().write(value[:3])
        partial = Partial()
        receipt = writer.write_bundle(manifest, streams, partial)
        self.assertEqual(receiver.verify_bundle(io.BytesIO(partial.getvalue())), receipt.metadata())
        self.assertFalse(partial.closed)
        for phase in ("write", "flush", "zero", "public_error"):
            class Broken(io.BytesIO):
                def write(self, value):
                    if phase == "zero":
                        return 0
                    if phase == "write":
                        super().write(value[:3])
                        raise OSError("PRIVATE_SINK_FAILURE")
                    if phase == "public_error":
                        error = writer.BackupBundleWriteError("invalid_input")
                        error.args = ("PRIVATE_SINK_FAILURE",)
                        raise error
                    return super().write(value)

                def flush(self):
                    if phase == "flush":
                        raise OSError("PRIVATE_SINK_FAILURE")
                    return super().flush()
            sink = Broken()
            with self.assertRaises(writer.BackupBundleWriteError) as caught:
                writer.write_bundle(manifest, streams, sink)
            self.assertEqual(str(caught.exception), writer.MESSAGES["sink_failure"])
            self.assertNotIn("PRIVATE_", "".join(traceback.format_exception(caught.exception)))
            self.assertFalse(sink.closed)
            if phase in ("write", "flush"):
                self.assertTrue(sink.getvalue())


if __name__ == "__main__":
    unittest.main()

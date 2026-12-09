from dataclasses import replace
import hashlib
import io
import json
import unittest
from unittest.mock import Mock, patch

from infra.migration import verify_new_work_export as verifier
from packages.contracts.backup import manifest as backup
from packages.contracts.migration import final_snapshot, reconcile, rollback


def _sha(value):
    return hashlib.sha256(value).hexdigest()


class NewWorkExportTests(unittest.TestCase):
    def setUp(self):
        self.identity = final_snapshot.SnapshotIdentity("new-system", "cases", "inventory-7", "r4", "mapping-v1")
        self.originals = {"a": b"\xff\x00\r\n" + b"a" * backup.MAX_CHUNK_BYTES, "b": b"", "c": b"last"}
        self.rows = tuple(final_snapshot.InventoryEntry(
            reconcile.SourceIdentity("new-system", "cases", key), "case-v2", _sha(value), len(value),
        ) for key, value in reversed(tuple(self.originals.items())))
        self.inventory = final_snapshot.build_snapshot(self.identity, self.rows)
        self.fields = {"export_id": "separate-7", "inventory_manifest_sha256": self.inventory.manifest_sha256,
                       "source_system": "new-system"}
        self.payload = b"".join(self.originals[key] for key in sorted(self.originals))
        self.wire = self._wire()
        self.pin = rollback.ExportReceipt("separate-7", self.inventory.manifest_sha256, _sha(self.wire), len(self.wire))

    def _wire(self, **changes):
        header = json.dumps(self.fields | changes, sort_keys=True, separators=(",", ":")).encode("ascii")
        return b"omniforge-new-work-export-v1\n" + header + b"\n" + self.payload

    def verify(self, stream, **changes):
        options = {"inventory": self.inventory, "expected": self.pin}
        return verifier.verify_new_work_export(stream, **(options | changes))

    def refuse(self, stream, category, scope, **changes):
        with self.assertRaises(verifier.NewWorkExportError) as caught:
            self.verify(stream, **changes)
        self.assertEqual((caught.exception.category, caught.exception.scope), (category, scope))
        self.assertEqual(str(caught.exception), "New-work export evidence refused")

    def test_exact_originals_in_sorted_inventory_order_and_eof(self):
        original = io.BytesIO(self.wire)
        self.assertEqual(self.verify(original), self.pin)
        self.assertEqual(original.tell(), len(self.wire))
        self.assertFalse(original.closed)
        self.assertEqual(self.verify(io.BytesIO(self.wire), inventory=final_snapshot.build_snapshot(
            self.identity, self.rows[::-1])), self.pin)

    def test_partial_payload_reads_are_supported_within_the_budget(self):
        class Partial(io.BytesIO):
            def read(self, size):
                return super().read(min(37, size))

        self.assertEqual(self.verify(Partial(self.wire)), self.pin)
        with patch.object(backup, "MAX_CHUNKS_PER_MEMBER", 1):
            self.refuse(Partial(self.wire), "unknown", "chunk_limit")

    def test_missing_and_corrupt_originals_and_trailing_bytes_are_distinct(self):
        self.refuse(io.BytesIO(self.wire[:-1]), "missing", "original_bytes")
        self.refuse(io.BytesIO(self.wire[:-1] + b"X"), "mismatch", "original_bytes")
        self.refuse(io.BytesIO(self.wire + b"\x00"), "mismatch", "package_eof")
        self.refuse(io.BytesIO(self.wire), "mismatch", "package_digest",
                    expected=replace(self.pin, package_sha256="0" * 64))

    def test_header_binds_export_inventory_and_source(self):
        for changes in ({"export_id": "different"}, {"source_system": "other-system"},
                        {"inventory_manifest_sha256": "0" * 64}):
            with self.subTest(changes=changes):
                self.refuse(io.BytesIO(self._wire(**changes)), "mismatch", "export_header")
        self.refuse(io.BytesIO(self.wire.replace(b"export-v1", b"export-v2", 1)), "unknown", "package_format")
        self.refuse(io.BytesIO(b"omniforge-new-work-export-v1\nempty"), "missing", "export_header")

    def test_pin_validation_and_package_limits_precede_stream_use(self):
        stream = Mock()
        self.refuse(stream, "missing", "export_pin", expected=None)
        self.refuse(stream, "missing", "export_inventory", inventory=None)
        self.refuse(stream, "mismatch", "package_size", expected=replace(self.pin, package_bytes=123))
        stale = final_snapshot.build_snapshot(replace(self.identity, source_revision="other"), self.rows)
        self.refuse(stream, "conflict", "export_inventory", inventory=stale)
        with patch.object(backup, "MAX_MEMBER_BYTES", 8):
            self.refuse(stream, "unknown", "package_limit")
        stream.readline.assert_not_called()
        stream.read.assert_not_called()
        self.refuse(None, "missing", "package_stream")

    def test_stream_faults_fail_without_leaking_errors_or_closing(self):
        stream = Mock(wraps=io.BytesIO(self.wire))
        stream.read.side_effect = OSError("/private/path")
        self.refuse(stream, "unknown", "original_bytes")
        stream.close.assert_not_called()
        stream.read.side_effect = None
        stream.readline.return_value = bytearray(verifier.MAGIC)
        self.refuse(stream, "unknown", "package_format")

    def test_reader_callback_cannot_replace_the_independent_digest(self):
        pin = replace(self.pin, package_sha256="0" * 64)
        wire, expected_digest = self.wire, self.pin.package_sha256

        class ReplacingStream(io.BytesIO):
            def readline(self, size):
                object.__setattr__(pin, "package_sha256", expected_digest)
                return super().readline(size)

        self.refuse(ReplacingStream(wire), "mismatch", "package_digest", expected=pin)

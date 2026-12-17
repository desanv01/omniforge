from dataclasses import replace
import hashlib
import io
import unittest
from unittest.mock import patch

from infra.migration import build_new_work_export as producer
from infra.migration import verify_new_work_export as verifier
from packages.contracts.backup import manifest as backup
from packages.contracts.migration import final_snapshot, reconcile


class BuildNewWorkExportTests(unittest.TestCase):
    def setUp(self):
        identity = final_snapshot.SnapshotIdentity("omniforge", "cases", "inventory-1", "r7", "mapping-v1")
        self.originals = tuple(producer.Original(reconcile.SourceIdentity("omniforge", "cases", key),
                                                 "r1", data)
                               for key, data in (("z", b"\x00\xff" + b"a" * backup.MAX_CHUNK_BYTES),
                                                 ("a", b""), ("b", b"exact\r\n")))
        self.inventory = final_snapshot.build_snapshot(identity, tuple(
            final_snapshot.InventoryEntry(item.source, item.source_revision,
                                          hashlib.sha256(item.data).hexdigest(), len(item.data))
            for item in self.originals
        ))

    def build(self, **changes):
        inputs = dict(inventory=self.inventory, originals=self.originals,
                      expected_inventory_sha256=self.inventory.manifest_sha256,
                      export_id="export-1", legacy_backup_id="legacy-backup-1")
        return producer.build_new_work_export(**(inputs | changes))

    def refuse(self, category, scope, **changes):
        with self.assertRaises(verifier.NewWorkExportError) as caught:
            self.build(**changes)
        self.assertEqual((caught.exception.category, caught.exception.scope), (category, scope))
        self.assertEqual(str(caught.exception), "New-work export evidence refused")

    def test_deterministic_roundtrip_through_shipped_verifier(self):
        package = self.build()
        self.assertEqual(package, self.build(originals=self.originals[::-1]))
        expected_payload = self.originals[1].data + self.originals[2].data + self.originals[0].data
        self.assertEqual(package.wire.split(b"\n", 2)[2], expected_payload)
        self.assertEqual(package.receipt.package_bytes, len(package.wire))
        self.assertEqual(package.receipt.package_sha256, hashlib.sha256(package.wire).hexdigest())
        with io.BytesIO(package.wire) as stream:
            self.assertEqual(verifier.verify_new_work_export(
                stream, inventory=self.inventory, expected=package.receipt), package.receipt)
            self.assertEqual(stream.tell(), len(package.wire))

    def test_missing_duplicate_and_foreign_source_keys_refuse(self):
        original = self.originals[0]
        self.refuse("missing", "originals", originals=None)
        self.refuse("missing", "original", originals=self.originals[1:])
        self.refuse("conflict", "duplicate_source", originals=(*self.originals, original))
        alias = replace(original, source=replace(original.source, source_entity="foreign"))
        self.refuse("conflict", "original_source", originals=(*self.originals, alias))

    def test_changed_revision_size_hash_and_mutable_bytes_refuse(self):
        original, *rest = self.originals
        for category, scope, replacement in (
            ("conflict", "original_revision", replace(original, source_revision="r2")),
            ("mismatch", "original_bytes", replace(original, data=original.data[:-1])),
            ("mismatch", "original_bytes", replace(original, data=b"z" + original.data[1:])),
            ("unknown", "original", replace(original, data=bytearray(original.data))),
        ):
            with self.subTest(scope=scope):
                self.refuse(category, scope, originals=(replacement, *rest))

    def test_inventory_pin_separate_export_id_and_bounds(self):
        self.refuse("conflict", "export_inventory", expected_inventory_sha256="0" * 64)
        self.refuse("missing", "export_inventory", expected_inventory_sha256=None)
        self.refuse("conflict", "export_id", export_id="legacy-backup-1")
        self.refuse("unknown", "export_id", export_id="C:/private/export")
        for name, limit in (("MAX_MEMBERS", 2), ("MAX_MEMBER_BYTES", 1), ("MAX_TOTAL_BYTES", 1)):
            with patch.object(backup, name, limit):
                self.refuse("unknown", "package_limit")

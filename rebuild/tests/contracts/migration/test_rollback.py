"""Synthetic rollback verification through the shipped backup and snapshot contracts."""
from dataclasses import FrozenInstanceError, replace
import hashlib
import io
import unittest

from infra.backup import restore_preservation as preservation
from packages.contracts.backup import manifest
from packages.contracts.migration import final_snapshot, reconcile, rollback
from tests.contracts.backup import test_restore_preservation as restore_fixture


def _snapshot(system, inventory_id, revision, payload):
    source = reconcile.SourceIdentity(system, "cases", "selected-case")
    identity = final_snapshot.SnapshotIdentity(system, "rollback-fixture", inventory_id, revision, "mapping-v1")
    entry = final_snapshot.InventoryEntry(source, "case-v1", hashlib.sha256(payload).hexdigest(), len(payload))
    return final_snapshot.build_snapshot(identity, (entry,))


class RollbackTests(unittest.TestCase):
    def setUp(self):
        fixture = restore_fixture.RestorePreservationTests()
        fixture.setUp()
        self.legacy = _snapshot("legacy", fixture.authorization.snapshot_id, "legacy-r1", b"original")
        self.new_work = _snapshot("omniforge", "export-inventory", "new-r2", b"new work")
        self.export = rollback.ExportReceipt("separate-export", self.new_work.manifest_sha256,
                                             hashlib.sha256(b"synthetic portable package").hexdigest(), 26)
        self.pins = rollback.RollbackPins(
            "rollback-1", self.legacy, self.new_work, fixture.authorization,
            preservation.observation_sha256(fixture.after), self.export,
        )
        self.arguments = dict(
            pins=self.pins, recovered_inventory=self.legacy, declaration=fixture.declaration,
            integrity=manifest.verify_streams(fixture.declaration, tuple(
                manifest.SuppliedStream(name, (data,)) for name, (_, _, data) in fixture.payloads.items()
            )),
            observation=fixture.after, preservation=preservation.validate_restore(
                fixture.authorization, fixture.declaration, io.BytesIO(fixture.wire), fixture.before, fixture.after,
            ),
            exported_inventory=self.new_work, export_receipt=self.export,
        )

    def check(self, **changes):
        return rollback.verify_rollback(**(self.arguments | changes))

    def refuse(self, category, scope, **changes):
        with self.assertRaises(rollback.RollbackEvidenceError) as caught:
            self.check(**changes)
        self.assertEqual((caught.exception.category, caught.exception.scope), (category, scope))
        self.assertEqual(str(caught.exception), "Rollback preservation evidence refused")

    def test_matches_exact_backup_restore_and_separate_export(self):
        receipt = self.check()
        self.assertEqual(receipt.verified_backup_members, 3)
        self.assertEqual(receipt.verified_associations, 2)
        self.assertEqual(receipt.recovered_counts, self.arguments["preservation"].counts)
        self.assertEqual(receipt.legacy_manifest_sha256, self.legacy.manifest_sha256)
        self.assertEqual(receipt.export_manifest_sha256, self.new_work.manifest_sha256)
        self.assertEqual(receipt.export_inventory_count, 1)
        self.assertEqual(receipt.export_inventory_bytes, 8)
        self.assertEqual(receipt.export_package_sha256, self.export.package_sha256)
        self.assertEqual(self.arguments["declaration"].manifest_sha256, receipt.backup_manifest_sha256)
        with self.assertRaises(FrozenInstanceError):
            receipt.export_id = "replacement"

    def test_reports_missing_evidence_at_each_boundary(self):
        for field, scope in (
            ("pins", "rollback_pins"), ("recovered_inventory", "recovered_inventory"),
            ("exported_inventory", "exported_inventory"), ("export_receipt", "new_work_export"),
            ("declaration", "backup_manifest"), ("integrity", "backup_integrity"),
            ("observation", "recovered_observation"), ("preservation", "restore_receipt"),
        ):
            with self.subTest(field=field):
                self.refuse("missing", scope, **{field: None})

    def test_inventory_revision_and_export_are_independently_pinned(self):
        changed = _snapshot("legacy", self.legacy.identity.inventory_id, "other-revision", b"original")
        self.refuse("conflict", "recovered_inventory", recovered_inventory=changed)
        self.refuse("conflict", "exported_inventory", exported_inventory=self.legacy)
        self.refuse("conflict", "new_work_export",
                    export_receipt=replace(self.export, package_sha256="c" * 64))
        self.refuse("conflict", "new_work_export",
                    export_receipt=replace(self.export, package_bytes=self.export.package_bytes + 1))

    def test_recovered_resource_integrity_and_restore_counts_are_exact(self):
        observation = self.arguments["observation"]
        self.refuse("conflict", "recovered_observation",
                    observation=replace(observation, identity=self.pins.backup.source))
        changed = replace(observation, reads=())
        self.refuse("count", "recovered_observation", observation=changed)
        receipt = self.arguments["preservation"]
        self.refuse("conflict", "restore_receipt", preservation=replace(receipt, verified_associations=1))
        self.refuse("unknown", "restore_receipt", preservation=replace(receipt, verified_associations=True))
        self.refuse("conflict", "restore_receipt", preservation=replace(receipt, bundle_sha256="e" * 64))
        integrity = self.arguments["integrity"]
        self.refuse("conflict", "backup_integrity",
                    integrity=replace(integrity, verified_bytes=integrity.verified_bytes + 1))

    def test_downgrade_activation_and_reused_export_are_refused(self):
        for policy in ({"operation": "downgrade"}, {"activate": True}, {"activate": 0},
                       {"new_work_handling": "merge_into_legacy"}):
            with self.subTest(policy=policy):
                self.refuse("conflict", "rollback_operation", pins=replace(self.pins, **policy))
        for changed in (replace(self.export, export_id=self.pins.backup.backup_id),
                        replace(self.export, package_sha256=self.pins.backup.bundle_sha256)):
            self.refuse("conflict", "export_separation", pins=replace(self.pins, new_work_export=changed))
        self.refuse("conflict", "resource_separation",
                    pins=replace(self.pins, backup=replace(self.pins.backup, destination=self.pins.backup.source)))

    def test_invalid_metadata_is_fixed_and_does_not_leak(self):
        self.refuse("unknown", "new_work_export", export_receipt=replace(self.export, package_bytes=True))
        self.refuse("unknown", "rollback_pins", pins=replace(self.pins, rollback_id="C:/private/root"))
        self.refuse("unknown", "export_pin",
                    pins=replace(self.pins, new_work_export=replace(self.export, export_id="password")))

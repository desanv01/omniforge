from dataclasses import FrozenInstanceError, replace
import hashlib
import json
import unittest
from uuid import UUID

from packages.contracts.migration import final_snapshot as final
from packages.contracts.migration import legacy_case, legacy_case_archive, reconcile


IDENTITY = final.SnapshotIdentity("legacy", "selected-history", "inventory-1", "checkpoint-a",
                                  legacy_case.MAPPING_VERSION)
SHA = "a" * 64


def entry(source_id, *, source_revision="row-v1", content_sha256=SHA, content_bytes=12):
    return final.InventoryEntry(reconcile.SourceIdentity("legacy", "defensive_cases", source_id),
                                source_revision, content_sha256, content_bytes)


def record(row, disposition="converted", target_id=1, sha="b" * 64):
    if disposition in ("unsupported", "conflict"):
        return reconcile.MigrationRecord(row.source, disposition, reason_code="synthetic-reason")
    entity = "artifacts" if disposition == "archived" else "cases"
    return reconcile.MigrationRecord(row.source, disposition,
                                     reconcile.TargetReference("omniforge", entity, UUID(int=target_id)), sha)


def mapping(snapshot, *rows):
    identity = snapshot.identity
    return final.MappingReceipt(snapshot.manifest_sha256,
                                reconcile.MigrationLedger(identity.scope, identity.mapping_version, rows))


class FinalSnapshotTests(unittest.TestCase):
    def assert_refused(self, category, scope, operation):
        with self.assertRaises(final.FinalSnapshotError) as caught:
            operation()
        self.assertEqual((caught.exception.category, caught.exception.scope), (category, scope))
        self.assertEqual(str(caught.exception), "Final migration snapshot evidence refused")

    def findings(self, report):
        return {(item.category, item.scope, item.source.source_id) for item in report.findings}

    def _delta(self, base, snapshot, additions, **pins):
        delta = final.build_delta(base_manifest_sha256=base.manifest_sha256,
                                  final_manifest_sha256=snapshot.manifest_sha256, additions=additions)
        return self._validate(base, snapshot, delta, **pins)

    def _validate(self, base, snapshot, delta, **pins):
        checks = {"expected_base_sha256": base.manifest_sha256,
                  "expected_final_sha256": snapshot.manifest_sha256}
        return final.validate_append_only(base, snapshot, delta, **(checks | pins))

    def _reconcile(self, snapshot, expected, observed, archive_rows=(), **pins):
        options = {"expected_manifest_sha256": snapshot.manifest_sha256,
                   "archives": final.ArchiveReceipts(snapshot.manifest_sha256, archive_rows)}
        return final.reconcile_snapshot(snapshot, expected=expected, observed=observed, **(options | pins))

    def test_canonical_snapshot_separates_inventory_content_and_identity(self):
        rows = entry("two"), entry("one", content_bytes=34)
        snapshot = final.build_snapshot(IDENTITY, rows)
        self.assertEqual(snapshot, final.build_snapshot(IDENTITY, rows[::-1]))
        self.assertEqual((snapshot.entry_count, snapshot.total_bytes), (2, 46))
        for field in ("inventory_id", "source_revision", "scope", "mapping_version"):
            with self.subTest(field=field):
                different = final.build_snapshot(replace(IDENTITY, **{field: "new"}), rows)
                self.assertEqual(different.inventory_sha256, snapshot.inventory_sha256)
                self.assertNotEqual(different.manifest_sha256, snapshot.manifest_sha256)
        revised = final.build_snapshot(IDENTITY, (replace(rows[0], source_revision="row-v2"), rows[1]))
        self.assertNotEqual(revised.inventory_sha256, snapshot.inventory_sha256)
        with self.assertRaises(FrozenInstanceError):
            snapshot.entries[0].content_bytes = 5
        object.__setattr__(rows[1].source, "source_id", "changed-after-build")
        self.assertEqual(snapshot.entries[0].source.source_id, "one")

    def test_exact_limits_and_closed_inventory(self):
        rows = tuple(entry(str(i), content_bytes=0) for i in range(reconcile.MAX_RECORDS))
        self.assertEqual(final.build_snapshot(IDENTITY, rows).entry_count, reconcile.MAX_RECORDS)
        self.assert_refused("limit", "inventory", lambda: final.build_snapshot(IDENTITY, rows + (entry("extra"),)))
        self.assert_refused("limit", "inventory", lambda: final.build_snapshot(
            IDENTITY, (entry("one", content_bytes=final.MAX_SOURCE_BYTES), entry("two"))))
        row = entry("one")
        self.assert_refused("conflict", "duplicate_source", lambda: final.build_snapshot(IDENTITY, (row, row)))
        self.assert_refused("conflict", "inventory_source", lambda: final.build_snapshot(
            IDENTITY, (replace(row, source=replace(row.source, source_system="unrelated")),)))
        for invalid in (True, -1, final.MAX_SOURCE_BYTES + 1):
            self.assert_refused("unknown", "inventory_entry", lambda: final.build_snapshot(
                IDENTITY, (replace(row, content_bytes=invalid),)))
        self.assert_refused("unknown", "inventory", lambda: final.build_snapshot(IDENTITY, [row]))
        self.assert_refused("unknown", "inventory_entry", lambda: final.build_snapshot(
            IDENTITY, (replace(row, source_revision="/private/inventory"),)))

    def test_append_only_and_explicit_empty_delta_for_a_new_inventory(self):
        rows = entry("one"), entry("two"), entry("three")
        base = final.build_snapshot(IDENTITY, rows[:1])
        next_identity = replace(IDENTITY, inventory_id="inventory-2", source_revision="checkpoint-b")
        snapshot = final.build_snapshot(next_identity, rows)
        result = self._delta(base, snapshot, rows[1:])
        self.assertTrue(result.matches)
        self.assertEqual((result.base_count, result.final_count, result.added_count), (1, 3, 2))
        self.assertEqual(result, self._delta(base, snapshot, rows[:0:-1]))
        self.assertTrue(self._delta(base, final.build_snapshot(next_identity, rows[:1]), ()).matches)
        for bad in (replace(next_identity, inventory_id=IDENTITY.inventory_id),
                    replace(next_identity, source_revision=IDENTITY.source_revision),
                    replace(next_identity, mapping_version="mapping-switch")):
            self.assert_refused("conflict", "snapshot_lineage",
                                lambda: self._delta(base, final.build_snapshot(bad, rows), rows[1:]))

    def test_append_validation_distinguishes_removal_mutation_and_undeclared_additions(self):
        gone, kept, incoming = entry("gone"), entry("kept"), entry("incoming")
        base = final.build_snapshot(IDENTITY, (gone, kept))
        identity = replace(IDENTITY, inventory_id="inventory-2", source_revision="checkpoint-b")
        snapshot = final.build_snapshot(identity, (replace(kept, source_revision="row-v2"), incoming))
        report = self._delta(base, snapshot, (kept, entry("not-observed")))
        self.assertFalse(report.matches)
        self.assertEqual(self.findings(report), {
            ("missing", "retained_inventory", "gone"), ("conflict", "retained_inventory", "kept"),
            ("missing", "declared_additions", "kept"), ("missing", "declared_additions", "not-observed"),
            ("unknown", "declared_additions", "incoming"), ("conflict", "redeclared_source", "kept"),
        })
        different_entry = replace(incoming, content_sha256="c" * 64)
        result = self._delta(base, snapshot, (different_entry,))
        self.assertIn(("conflict", "declared_additions", "incoming"), self.findings(result))

    def test_snapshot_and_delta_seals_reject_substitution_and_forged_counts(self):
        row = entry("one")
        base = final.build_snapshot(IDENTITY, ())
        identity = replace(IDENTITY, inventory_id="inventory-2", source_revision="checkpoint-b")
        snapshot = final.build_snapshot(identity, (row,))
        delta = final.build_delta(base_manifest_sha256=base.manifest_sha256,
                                  final_manifest_sha256=snapshot.manifest_sha256, additions=(row,))
        self.assert_refused("missing", "base_snapshot", lambda: self._validate(base, snapshot, delta,
                                                                              expected_base_sha256=None))
        self.assert_refused("conflict", "final_snapshot", lambda: self._validate(
            base, snapshot, delta, expected_final_sha256=base.manifest_sha256))
        self.assert_refused("conflict", "final_snapshot", lambda: self._validate(
            base, replace(snapshot, entry_count=4), delta))
        self.assert_refused("unknown", "final_snapshot", lambda: self._validate(
            base, replace(snapshot, schema_version=True), delta))
        self.assert_refused("conflict", "delta_endpoints", lambda: self._validate(
            base, snapshot, replace(delta, base_manifest_sha256="0" * 64)))
        self.assert_refused("conflict", "delta", lambda: self._validate(
            base, snapshot, replace(delta, delta_sha256="0" * 64)))
        self.assert_refused("unknown", "delta", lambda: self._validate(
            base, snapshot, replace(delta, added_count=True)))

    def test_real_archive_metadata_adapter_and_both_mapping_digests(self):
        stamp = "2026-12-08T00:00:00Z"
        original = json.dumps({"id": "7", "title": "Synthetic case", "question": "Which fixture?",
                               "created_at": stamp}).encode("ascii")
        case = legacy_case.project_legacy_case(original, source_system="legacy", source_id="7", created_at=stamp)
        archived = final.InventoryEntry(case.source, "row-7", hashlib.sha256(original).hexdigest(), len(original))
        converted = entry("9")
        actual = record(archived, "archived", 9, archived.content_sha256)
        vetted = legacy_case_archive.observe_legacy_case_archive(
            original, source_system="legacy", source_id="7", created_at=stamp, archived_bytes=original,
            mapping_version=legacy_case.MAPPING_VERSION, candidate_case_id=case.candidate.id, archive_record=actual,
        )
        snapshot = final.build_snapshot(IDENTITY, (converted, archived))
        expected = mapping(snapshot, actual, record(converted))
        observed = mapping(snapshot, record(converted), actual)
        report = self._reconcile(snapshot, expected, observed, (final.ArchiveReceipt.from_legacy_case(vetted),))
        self.assertTrue(report.matches)
        self.assertEqual(report.inventory_count, 2)
        self.assertEqual(report.inventory_bytes, len(original) + 12)
        self.assertEqual(report.observed_archive_count, 1)
        self.assertEqual(report.mapping.expected_sha256, report.mapping.observed_sha256)
        self.assertNotIn("Synthetic case", repr(report))
        self.assert_refused("conflict", "legacy_archive", lambda: final.ArchiveReceipt.from_legacy_case(
            replace(vetted, archive_sha256="b" * 64)))

    def test_final_reports_distinct_archive_mapping_and_inventory_failures(self):
        unknown, lost, retained, archived = (entry(name) for name in ("unknown", "lost", "retained", "archived"))
        snapshot = final.build_snapshot(IDENTITY, (lost, retained, archived, entry("omitted")))
        archived_row = record(archived, "archived", 4, SHA)
        expected = mapping(snapshot, record(lost), record(retained), archived_row)
        observed = mapping(snapshot, record(unknown), record(retained, target_id=8), archived_row)
        result = self._reconcile(snapshot, expected, observed, (
            final.ArchiveReceipt(archived_row, archived.content_bytes + 1),
            final.ArchiveReceipt(record(unknown, "archived", 5, SHA), unknown.content_bytes),
        ))
        self.assertFalse(result.matches)
        self.assertEqual(self.findings(result), {
            ("missing", "expected_mapping", "omitted"), ("missing", "observed_mapping", "lost"),
            ("unknown", "observed_mapping", "unknown"), ("conflict", "observed_mapping", "retained"),
            ("conflict", "archive_receipts", "archived"), ("unknown", "archive_receipts", "unknown"),
        })
        absent = self._reconcile(snapshot, expected, expected)
        self.assertIn(("missing", "archive_receipts", "archived"), self.findings(absent))
        other_target = record(archived, "archived", 22, SHA)
        incorrect_ref = self._reconcile(snapshot, expected, expected,
                                        (final.ArchiveReceipt(other_target, archived.content_bytes),))
        self.assertIn(("conflict", "archive_receipts", "archived"), self.findings(incorrect_ref))

    def test_agreeing_unresolved_dispositions_do_not_pass_final_reconciliation(self):
        left, right = entry("left"), entry("right")
        snapshot = final.build_snapshot(IDENTITY, (left, right))
        receipts = mapping(snapshot, record(left, "unsupported"), record(right, "conflict"))
        report = self._reconcile(snapshot, receipts, receipts)
        self.assertTrue(report.mapping.matches)
        self.assertTrue(report.mapping.has_exceptions)
        self.assertFalse(report.matches)
        self.assertEqual(self.findings(report), {
            ("unknown", "mapping_disposition", "left"), ("conflict", "mapping_disposition", "right"),
        })

    def test_vetted_empty_archive_metadata_keeps_exact_zero_size(self):
        row = entry("empty", content_bytes=0, content_sha256=hashlib.sha256(b"").hexdigest())
        snapshot = final.build_snapshot(IDENTITY, (row,))
        archived = record(row, "archived", 7, row.content_sha256)
        receipts = mapping(snapshot, archived)
        self.assertTrue(self._reconcile(snapshot, receipts, receipts, (final.ArchiveReceipt(archived, 0),)).matches)
        changed = self._reconcile(snapshot, receipts, receipts, (final.ArchiveReceipt(archived, 1),))
        self.assertEqual(self.findings(changed), {("conflict", "archive_receipts", "empty")})

    def test_stale_or_duplicate_evidence_is_refused_and_report_references_are_detached(self):
        row = entry("one")
        old = final.build_snapshot(IDENTITY, (row,))
        latest = final.build_snapshot(replace(IDENTITY, source_revision="checkpoint-b", inventory_id="latest"), (row,))
        old_mapping = mapping(old, record(row))
        expected = mapping(latest, record(row))
        self.assert_refused("conflict", "observed_mapping", lambda: self._reconcile(latest, expected, old_mapping))
        self.assert_refused("conflict", "archive_receipts", lambda: self._reconcile(
            latest, expected, expected, archives=final.ArchiveReceipts(old.manifest_sha256, ())))
        self.assert_refused("missing", "archive_receipts", lambda: self._reconcile(
            latest, expected, expected, archives=None))
        repeated = mapping(latest, record(row), record(row))
        self.assert_refused("conflict", "mapping_receipts", lambda: self._reconcile(latest, expected, repeated))
        archive = final.ArchiveReceipt(record(row, "archived", 7, SHA), 12)
        self.assert_refused("conflict", "duplicate_archive", lambda: self._reconcile(
            latest, expected, expected, (archive, archive)))
        observed = mapping(latest, record(row, target_id=2))
        report = self._reconcile(latest, expected, observed)
        object.__setattr__(observed.ledger.records[0].source, "source_id", "later-mutation")
        self.assertEqual(report.mapping.changed[0].observed.source.source_id, "one")
        self.assertEqual(report.findings[0].source.source_id, "one")

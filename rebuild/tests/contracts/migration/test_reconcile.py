"""Small synthetic expected/observed ledgers through the normal import path."""
from dataclasses import FrozenInstanceError, replace
from uuid import UUID
import unittest
from unittest.mock import patch

from packages.contracts.evidence.models import Provenance
from packages.contracts.migration import reconcile as migration


TARGET = migration.TargetReference("new-store", "case", UUID(int=1))


def converted(key="one", **changes):
    values = dict(source=migration.SourceIdentity("synthetic", "case", key),
                  disposition="converted", target=TARGET, payload_sha256="a" * 64)
    values.update(changes)
    return migration.MigrationRecord(**values)


def exception(key, disposition="unsupported", reason="unmapped-entity"):
    return migration.MigrationRecord(migration.SourceIdentity("synthetic", "case", key),
                                     disposition, reason_code=reason)


def ledger(*records, **changes):
    values = dict(scope="fixture-1", mapping_version="mapping-v1", records=tuple(records))
    values.update(changes)
    return migration.MigrationLedger(**values)


class ReconciliationTests(unittest.TestCase):
    def rejects(self, code, expected, observed=None):
        with self.assertRaises(migration.ReconciliationError) as caught:
            migration.reconcile_ledgers(expected, ledger() if observed is None else observed)
        self.assertEqual(caught.exception.code, code)
        return caught.exception

    def test_happy_path_all_dispositions_and_explicit_exceptions(self):
        rows = (converted(), converted("two", disposition="archived"),
                exception("three"), exception("four", "conflict", "duplicate-target"))
        result = migration.reconcile_ledgers(ledger(*rows), ledger(*rows[::-1]))
        self.assertTrue(result.matches)
        self.assertTrue(result.has_exceptions)
        self.assertEqual(result.matched_count, 4)
        self.assertEqual(result.expected_counts, migration.DispositionCounts(1, 1, 1, 1))
        self.assertEqual(result.observed_counts, result.expected_counts)
        self.assertEqual(result.expected_sha256, result.observed_sha256)
        self.assertEqual((result.missing, result.unexpected, result.changed), ((), (), ()))

    def test_missing_unexpected_and_changed_with_hand_counted_totals(self):
        old = converted("changed")
        new = replace(old, disposition="archived", target=replace(TARGET, target_entity="archive"))
        same = exception("same")
        result = migration.reconcile_ledgers(ledger(converted("missing"), old, same),
                                              ledger(converted("unexpected"), new, same))
        self.assertEqual(tuple(item.source.source_id for item in result.missing), ("missing",))
        self.assertEqual(tuple(item.source.source_id for item in result.unexpected), ("unexpected",))
        self.assertEqual(result.changed, (migration.ChangedEntry(old, new),))
        self.assertEqual(result.matched_count, 1)
        self.assertEqual(result.expected_counts, migration.DispositionCounts(2, 0, 1, 0))
        self.assertEqual(result.observed_counts, migration.DispositionCounts(1, 1, 1, 0))
        self.assertEqual(result.expected_counts.total,
                         result.matched_count + len(result.changed) + len(result.missing))
        self.assertEqual(result.observed_counts.total,
                         result.matched_count + len(result.changed) + len(result.unexpected))
        self.assertFalse(result.matches)

    def test_equal_counts_cannot_hide_payload_target_or_reason_changes(self):
        base = converted()
        for changed in (replace(base, payload_sha256="b" * 64),
                        replace(base, target=replace(TARGET, target_id=UUID(int=2))),
                        replace(base, target=replace(TARGET, target_system="other-store"))):
            with self.subTest(changed=changed):
                result = migration.reconcile_ledgers(ledger(base), ledger(changed))
                self.assertEqual(result.expected_counts, result.observed_counts)
                self.assertFalse(result.matches)
                self.assertNotEqual(result.expected_sha256, result.observed_sha256)
                self.assertEqual(result.changed, (migration.ChangedEntry(base, changed),))
        old = exception("one", "conflict", "target-collision")
        new = replace(old, reason_code="payload-disagreement")
        result = migration.reconcile_ledgers(ledger(old), ledger(new))
        self.assertEqual(result.changed[0].observed.reason_code, "payload-disagreement")
        self.assertTrue(result.has_exceptions)

    def test_different_identities_with_equal_counts_remain_missing_and_unexpected(self):
        result = migration.reconcile_ledgers(ledger(converted("one")), ledger(converted("two")))
        self.assertEqual(result.expected_counts, result.observed_counts)
        self.assertEqual((len(result.missing), len(result.unexpected), len(result.changed)), (1, 1, 0))
        self.assertFalse(result.matches)

    def test_duplicate_source_identities_refuse_on_either_side(self):
        row = converted()
        for duplicate in (row, replace(row, payload_sha256="b" * 64),
                          exception("one", "conflict", "collision")):
            bad = ledger(row, duplicate)
            self.rejects("duplicate_source", bad, ledger(row))
            self.rejects("duplicate_source", ledger(row), bad)

    def test_mapping_scope_and_schema_require_exact_compatibility(self):
        base = ledger(converted())
        self.rejects("incompatible_mapping", base, replace(base, mapping_version="mapping-v2"))
        self.rejects("incompatible_scope", base, replace(base, scope="fixture-2"))
        self.rejects("invalid_version", replace(base, schema_version=True), base)
        self.rejects("invalid_version", base, replace(base, schema_version=2))

    def test_disposition_target_and_digest_validation(self):
        base = converted()
        for bad in (replace(base, disposition="pending"), replace(base, disposition=True),
                    replace(base, target=None), replace(base, payload_sha256=None),
                    replace(base, payload_sha256="A" * 64), replace(base, reason_code="reason"),
                    replace(base, target=replace(TARGET, target_id=str(TARGET.target_id))),
                    replace(base, target=replace(TARGET, target_id=UUID(int=0)))):
            with self.subTest(row=bad):
                with self.assertRaises(migration.ReconciliationError):
                    migration.reconcile_ledgers(ledger(bad), ledger())
        for bad in (exception("one", reason=""), replace(exception("one"), target=TARGET),
                    replace(exception("one"), payload_sha256="a" * 64)):
            with self.assertRaises(migration.ReconciliationError):
                migration.reconcile_ledgers(ledger(), ledger(bad))

    def test_portable_identity_and_existing_provenance_projection(self):
        value = Provenance(source_system="synthetic", source_entity="case", source_id="one",
                           source_revision="old-revision", migration_version="mapping-v1")
        identity = migration.SourceIdentity.from_provenance(value)
        self.assertEqual(identity, converted().source)
        value.source_id = "changed"
        self.assertEqual(identity.source_id, "one")
        for key in ("", "white space", "../private", "C:/private", "é", "\ud800", "x" * 201):
            error = self.rejects("invalid_identity", ledger(converted(key)))
            if key:
                self.assertNotIn(key, str(error))
        self.rejects("invalid_identity", ledger(scope="x" * 101))
        self.rejects("invalid_identity", ledger(mapping_version=1))

    def test_exact_uuid_bits_are_validated_and_caller_metadata_is_normalized(self):
        for bits in (None, True, False, "1", 1.5, -1, 0, 1 << 128):
            malformed = UUID.__new__(UUID)
            object.__setattr__(malformed, "int", bits)
            bad = converted(target=replace(TARGET, target_id=malformed))
            with self.subTest(bits=bits):
                self.rejects("invalid_identity", ledger(bad))
                self.rejects("invalid_identity", ledger(), ledger(bad))
        missing = UUID.__new__(UUID)
        self.rejects("invalid_identity", ledger(converted(target=replace(TARGET, target_id=missing))))
        unusual = UUID(int=2)
        object.__setattr__(unusual, "is_safe", {"caller": []})
        row = converted(target=replace(TARGET, target_id=unusual))
        canonical = converted(target=replace(TARGET, target_id=UUID(int=2)))
        same = migration.reconcile_ledgers(ledger(row), ledger(canonical))
        self.assertTrue(same.matches)
        self.assertEqual(same.expected_sha256, same.observed_sha256)
        delta = migration.reconcile_ledgers(ledger(), ledger(row))
        admitted_id = delta.unexpected[0].target.target_id
        self.assertIsNot(admitted_id, unusual)
        self.assertEqual(admitted_id, UUID(int=2))
        self.assertEqual(admitted_id.is_safe, UUID(int=2).is_safe)
        object.__setattr__(unusual, "int", 3)
        self.assertEqual(delta.metadata()["unexpected"][0]["target"]["target_id"], str(UUID(int=2)))

    def test_record_bounds_strict_containers_and_empty_ledgers(self):
        empty = migration.reconcile_ledgers(ledger(), ledger())
        self.assertTrue(empty.matches)
        self.assertFalse(empty.has_exceptions)
        self.assertEqual(empty.expected_counts.total, 0)
        maximum = ledger(*(exception(str(index)) for index in range(1024)))
        self.assertEqual(migration.reconcile_ledgers(maximum, maximum).matched_count, 1024)
        self.rejects("record_limit", replace(maximum, records=maximum.records + (exception("extra"),)))
        self.rejects("invalid_ledger", {})
        self.rejects("invalid_ledger", ledger(records=[]))
        self.rejects("invalid_record", ledger(records=({},)))

    def test_determinism_immutability_and_fresh_metadata(self):
        expected = ledger(converted("b"), exception("a"), converted("c"))
        observed = ledger(converted("b", payload_sha256="b" * 64), converted("d"))
        result = migration.reconcile_ledgers(expected, observed)
        reordered = migration.reconcile_ledgers(replace(expected, records=expected.records[::-1]),
                                                 replace(observed, records=observed.records[::-1]))
        self.assertEqual(result, reordered)
        self.assertEqual(result.metadata(), reordered.metadata())
        original = result.metadata()
        edited = result.metadata()
        edited["changed"][0]["observed"]["target"]["target_id"] = "changed"
        edited["missing"].clear()
        self.assertEqual(result.metadata(), original)
        with self.assertRaises(FrozenInstanceError):
            result.changed[0].observed.payload_sha256 = "c" * 64
        with self.assertRaises(FrozenInstanceError):
            result.scope = "changed"

    def test_supplied_receipts_compare_with_selected_io_entrypoints_blocked(self):
        expected = ledger(converted())
        with patch("builtins.open", side_effect=AssertionError("unexpected file I/O")), \
             patch("subprocess.Popen", side_effect=AssertionError("unexpected process")), \
             patch("socket.socket", side_effect=AssertionError("unexpected network")):
            self.assertTrue(migration.reconcile_ledgers(expected, expected).matches)


if __name__ == "__main__":
    unittest.main()

"""Exercise reconciliation with synthetic owner-supplied inventories."""
from dataclasses import FrozenInstanceError, replace
import unittest
from uuid import UUID

from packages.contracts.detection import asset_inventory_reconciliation as inventory


SCOPE = inventory.Scope(UUID(int=1), "office-inventory")
START = "2026-12-08T01:00:00Z"
LATER = "2026-12-08T02:00:00Z"
NOW = "2026-12-08T03:00:00Z"
EXPIRY = "2026-12-08T04:00:00Z"
ORIGINAL = inventory.OriginalEvidence(UUID(int=2), UUID(int=3), "a" * 64, "b" * 64)
OBSERVED = inventory.Assertion("owner", "Facilities", "observed", 100)
INFERRED = inventory.Assertion("owner", "Operations", "inferred", 40)
MANUAL = inventory.Assertion("owner", "Facilities", "operator_entered", 70)
ASSET = inventory.AssetRecord("asset-1", (OBSERVED,))


def snapshot(*records, **overrides):
    fields = dict(scope=SCOPE, source_id="catalog", source_version="1.3.2+fixture", collected_at=START,
                  valid_until=EXPIRY, coverage="complete", original=ORIGINAL, records=records)
    return inventory.Inventory(**(fields | overrides))


def merge(*incoming, previous=(), as_of=NOW, source_ids=("catalog", "register")):
    return inventory.reconcile(scope=SCOPE, source_ids=source_ids, as_of=as_of,
                               incoming=incoming, previous=previous)


class InventoryReconciliationTests(unittest.TestCase):
    def test_exact_reimport_and_batch_permutations_have_identical_results(self):
        another = inventory.AssetRecord("asset-2", (MANUAL, INFERRED))
        first = snapshot(ASSET, another)
        reordered = snapshot(replace(another, assertions=(INFERRED, MANUAL, MANUAL)), ASSET)
        second = snapshot(ASSET, source_id="register")
        expected = merge(first, second)
        self.assertEqual(first.digest, reordered.digest)
        self.assertEqual(expected, merge(second, reordered, second, first,
                                         source_ids=("register", "catalog")))
        self.assertEqual(expected, merge(first, second, previous=expected.inventories))
        self.assertEqual(expected, merge(first, second, as_of="2026-12-08T11:00:00+08:00"))
        with self.assertRaises(FrozenInstanceError):
            first.records = ()

    def test_provenance_is_bound_to_exact_digest_and_retained(self):
        first = snapshot(ASSET)
        for override in (
            dict(source_version="1.3.3"),
            dict(collected_at="2026-12-08T09:00:00+08:00"),
            dict(valid_until="2026-12-08T12:00:00+08:00"),
            dict(original=replace(ORIGINAL, artifact_sha256="c" * 64)),
            dict(original=replace(ORIGINAL, provenance_sha256="d" * 64)),
            dict(original=replace(ORIGINAL, association_id=UUID(int=4))),
        ):
            with self.subTest(override=override):
                self.assertNotEqual(first.digest, snapshot(ASSET, **override).digest)
        result = merge(first)
        self.assertEqual(result.assets[0].sources[0].inventory_digests, (first.digest,))
        self.assertEqual(result.inventories[0].original, ORIGINAL)
        self.assertEqual(result.inventories[0].source_version, "1.3.2+fixture")
        self.assertEqual(result.inventories[0].collected_at, START)

    def test_latest_expired_inventory_blocks_older_current_assertions(self):
        old = snapshot(ASSET)
        stale = snapshot(ASSET, collected_at=LATER, valid_until=NOW)
        current = merge(old, stale)
        evidence = current.assets[0].sources[0]
        self.assertEqual((evidence.status, evidence.record), ("stale", None))
        self.assertEqual(evidence.inventory_digests, (stale.digest,))
        self.assertEqual(current, merge(old, previous=current.inventories))
        self.assertEqual(current.inventories, (old, stale))

    def test_late_historical_import_keeps_newer_present_claim(self):
        old = snapshot(replace(ASSET, retired=True))
        new = snapshot(ASSET, collected_at=LATER)
        expected = merge(old, new)
        self.assertEqual(expected, merge(old, previous=merge(new).inventories))
        self.assertEqual(expected.assets[0].sources[0].status, "present")

    def test_foreign_case_scope_and_unadmitted_source_refuse_entire_merge(self):
        for override in (
            dict(scope=replace(SCOPE, case_id=UUID(int=5))),
            dict(scope=replace(SCOPE, scope_id="other-inventory")),
            dict(source_id="foreign-source"),
        ):
            with self.subTest(override=override):
                foreign = snapshot(ASSET, **override)
                with self.assertRaisesRegex(inventory.InventoryError, "^foreign_inventory$"):
                    merge(snapshot(ASSET), foreign)
                with self.assertRaisesRegex(inventory.InventoryError, "^foreign_inventory$"):
                    merge(snapshot(ASSET), previous=(foreign,))

    def test_disagreement_keeps_values_basis_confidence_and_source_references(self):
        manual = snapshot(replace(ASSET, assertions=(MANUAL, OBSERVED)))
        observed_elsewhere = snapshot(replace(ASSET, assertions=(INFERRED,)), source_id="register")
        asset, = merge(observed_elsewhere, manual).assets
        conflict, = asset.assertion_conflicts
        self.assertEqual((conflict.field, conflict.related_asset_id, conflict.values),
                         ("owner", None, ("Facilities", "Operations")))
        self.assertEqual(set(asset.sources[0].record.assertions), {MANUAL, OBSERVED})
        self.assertEqual(asset.sources[1].record.assertions, (INFERRED,))
        self.assertEqual(asset.sources[1].inventory_digests, (observed_elsewhere.digest,))

    def test_related_identity_keeps_link_disagreement_without_creating_asset(self):
        link = inventory.Assertion("depends_on", "present", "inferred", 25, "unlisted-peer")
        denial = replace(link, value="absent", basis="operator_entered", confidence=90)
        record = replace(ASSET, assertions=(link, denial))
        asset, = merge(snapshot(record)).assets
        self.assertEqual(asset.asset_id, ASSET.asset_id)
        self.assertEqual(asset.assertion_conflicts, (inventory.AssertionConflict(
            "depends_on", "unlisted-peer", ("absent", "present"),
        ),))
        self.assertEqual(set(asset.sources[0].record.assertions), {link, denial})

    def test_same_source_same_instant_disagreement_emits_ambiguous_coverage(self):
        baseline = snapshot(ASSET)
        omitted = snapshot(collected_at=LATER)
        listed = snapshot(ASSET, collected_at="2026-12-08T10:00:00+08:00")
        one = merge(omitted, listed, previous=(baseline,))
        self.assertEqual(one, merge(listed, omitted, baseline))
        evidence = one.assets[0].sources[0]
        self.assertEqual((evidence.status, evidence.record), ("ambiguous", None))
        self.assertEqual(set(evidence.inventory_digests), {omitted.digest, listed.digest})

    def test_complete_omission_is_source_local_absence_and_keeps_history(self):
        original = snapshot(ASSET)
        empty = snapshot(collected_at=LATER)
        independent = snapshot(ASSET, source_id="register")
        result = merge(empty, independent, previous=(original,))
        asset, = result.assets
        self.assertEqual(tuple(item.status for item in asset.sources), ("absent", "present"))
        self.assertTrue(all(not record.retired for item in result.inventories for record in item.records))
        self.assertIn(original, result.inventories)
        self.assertEqual(asset.sources[0].inventory_digests, (empty.digest,))
        # A source that never supplied this asset cannot establish its absence.
        unseen = merge(original, snapshot(source_id="register"))
        self.assertEqual(tuple(item.source_id for item in unseen.assets[0].sources), ("catalog",))

    def test_partial_and_unknown_omission_differ_from_explicit_retirement(self):
        previous = (snapshot(ASSET),)
        for coverage in ("partial", "unknown"):
            with self.subTest(coverage=coverage):
                omitted = snapshot(collected_at=LATER, coverage=coverage)
                self.assertEqual(merge(omitted, previous=previous).assets[0].sources[0].status, "unknown")
        retired = snapshot(replace(ASSET, retired=True), collected_at=LATER, coverage="partial")
        current = merge(retired, previous=previous)
        asset, = current.assets
        self.assertEqual(asset.sources[0].status, "retired")
        self.assertTrue(asset.sources[0].record.retired)
        independent = snapshot(ASSET, source_id="register")
        self.assertTrue(merge(independent, previous=current.inventories).assets[0].retirement_conflict)
        reappears = snapshot(ASSET, collected_at=NOW)
        updated = merge(reappears, previous=current.inventories)
        self.assertEqual(updated.assets[0].sources[0].status, "present")
        self.assertIn(retired, updated.inventories)

    def test_rejects_malformed_bounded_fields_with_fixed_codes(self):
        for build, code in (
            (lambda: snapshot(ASSET, ASSET), "duplicate_inventory_asset"),
            (lambda: snapshot(ASSET, source_version="v" * 101), "invalid_inventory_identity"),
            (lambda: snapshot(ASSET, coverage="all"), "invalid_inventory_coverage"),
            (lambda: snapshot(ASSET, valid_until=START), "invalid_inventory_validity"),
            (lambda: snapshot(ASSET, collected_at="2026-12-08T01:00:00-00:00"), "invalid_inventory_timestamp"),
            (lambda: snapshot(ASSET, collected_at="2026-02-30T01:00:00Z"), "invalid_inventory_timestamp"),
            (lambda: merge(snapshot(ASSET, collected_at=EXPIRY,
                                    valid_until="2026-12-08T05:00:00Z")), "future_inventory"),
            (lambda: replace(ORIGINAL, artifact_sha256="A" * 64), "invalid_inventory_digest"),
            (lambda: replace(ASSET, retired=1), "invalid_inventory_retirement"),
            (lambda: replace(OBSERVED, confidence=True), "invalid_inventory_assertion"),
            (lambda: replace(OBSERVED, value="\ud800"), "invalid_inventory_assertion"),
            (lambda: replace(OBSERVED, value="a" * 201), "invalid_inventory_assertion"),
            (lambda: replace(ASSET, assertions=(OBSERVED,) * 17), "invalid_inventory_collection"),
            (lambda: snapshot(*([ASSET] * 257)), "invalid_inventory_collection"),
            (lambda: merge(source_ids=("catalog", "catalog")), "invalid_inventory_sources"),
        ):
            with self.subTest(code=code):
                with self.assertRaisesRegex(inventory.InventoryError, f"^{code}$") as caught:
                    build()
                self.assertIsNone(caught.exception.__context__)

    def test_history_limit_preserves_the_prior_result_and_allows_replay(self):
        history = tuple(snapshot(ASSET, source_version=f"v{index}") for index in range(inventory.MAX_INVENTORIES))
        result = merge(*history)
        self.assertEqual(merge(history[0], previous=result.inventories), result)
        with self.assertRaisesRegex(inventory.InventoryError, "^inventory_history_limit$"):
            merge(snapshot(ASSET, source_version="new"), previous=result.inventories)
        self.assertEqual(len(result.inventories), inventory.MAX_INVENTORIES)

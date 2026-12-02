"""Invented component inventories only; no package or URL access."""
from copy import deepcopy
from dataclasses import FrozenInstanceError
from hashlib import sha256
import json
import unittest
from infra.supply_chain import cyclonedx_inventory as cdx

SERIAL = 'urn:uuid:12345678-1234-4234-8234-123456789abc'


def component(name='aurora-json', version='2.4.0', ref='local-1'):
    return {'type': 'library', 'group': 'org.invented', 'name': name, 'version': version, 'bom-ref': ref}


def body(revision=1, components=None):
    return dict(bomFormat='CycloneDX', specVersion='1.6', serialNumber=SERIAL, version=revision,
                components=[component(), component('harbor-cache', '1.8.2', 'local-2')] if components is None else components)


def load(value=None, **changes):
    value = body() if value is None else value
    value.update(changes)
    return cdx.import_inventory(json.dumps(value).encode(), scope='synthetic-inventory')


class InventoryTests(unittest.TestCase):
    def refuses(self, operation):
        with self.assertRaisesRegex(cdx.InventoryError, '^cyclonedx_inventory_refused$') as caught:
            operation()
        self.assertIsNone(caught.exception.__context__)

    def test_known_upgrade_removal_addition_and_local_ref_rebinding(self):
        before = load()
        after = load(body(2, [component(version='2.5.0', ref='renumbered-9'),
                              component('mariner-codec', '3.1.0', 'local-1')]))
        result = cdx.compare(before, after)
        self.assertEqual(result.disposition, 'compared_supplied_inventory')
        self.assertEqual([item.disposition for item in result.changes],
                         ['version_changed', 'removed_from_supplied_candidate', 'added_in_supplied_candidate'])
        self.assertEqual(result.completeness, 'unknown')
        self.assertEqual(result.asset_authority, 'not_established')
        self.assertEqual(result.changes[0].baseline_version, '2.4.0')
        self.assertEqual(result.changes[0].candidate_version, '2.5.0')

    def test_normalized_round_trip_preserves_all_admitted_fields_and_distinct_hash(self):
        raw = json.dumps(body(), indent=2).encode()
        imported = cdx.import_inventory(raw, scope='synthetic-inventory')
        normalized = cdx.export_inventory(imported)
        again = cdx.import_inventory(normalized, scope=imported.scope)
        self.assertEqual(cdx.export_inventory(again), normalized)
        self.assertEqual(json.loads(normalized), json.loads(raw))
        self.assertEqual(imported.source_sha256, sha256(raw).hexdigest())
        self.assertNotEqual(imported.source_sha256, again.source_sha256)
        self.assertEqual(imported.metadata()['normalized_sha256'], again.source_sha256)
        with self.assertRaises(FrozenInstanceError):
            imported.components[0].version = '9'
        self.assertNotIn('original', imported.metadata())

    def test_exact_replay_stale_same_revision_conflict_and_recoding(self):
        before = load()
        self.assertEqual(cdx.compare(before, before).disposition, 'exact_replay')
        stale = cdx.compare(load(body(3)), before)
        self.assertEqual((stale.disposition, stale.changes), ('stale_candidate', ()))
        conflict = load(body(1, [component(version='9')]))
        self.assertEqual(cdx.compare(before, conflict).disposition, 'conflicting_same_revision')
        recoded = cdx.import_inventory(cdx.export_inventory(before), scope=before.scope)
        self.assertEqual(cdx.compare(before, recoded).disposition, 'conflicting_same_revision')
        self.assertEqual(cdx.compare(before, load(body(2))).changes[0].disposition, 'version_retained')

    def test_duplicate_keys_refs_and_ambiguous_cross_revision_identity_refuse(self):
        self.refuses(lambda: cdx.import_inventory(b'{"bomFormat":"CycloneDX","bomFormat":"CycloneDX"}', scope='s'))
        for components in ([component(), component()],
                           [component(), component(version='3', ref='other')],
                           [component(), component('other', ref='local-1')]):
            self.refuses(lambda components=components: load(body(components=components)))

    def test_closed_profile_malformed_and_bounds(self):
        for changes in (dict(metadata={}), dict(dependencies=[]), dict(specVersion='1.5'),
                        dict(version=True), dict(version=0), dict(serialNumber='not-uuid')):
            self.refuses(lambda changes=changes: load(**changes))
        for field, value in [('purl', 'pkg:pypi/invented@1'), ('licenses', []), ('name', 'bad\ud800')]:
            item = component()
            item[field] = value
            self.refuses(lambda item=item: load(body(components=[item])))
        for raw in (b'', b'PRIVATE invalid', bytes(cdx.MAX_BYTES + 1), b'[[[[[]]]]]', b'{"version":NaN}'):
            self.refuses(lambda raw=raw: cdx.import_inventory(raw, scope='s'))
        self.refuses(lambda: load(body(components=[component()] * 1001)))
        self.refuses(lambda: cdx.export_inventory(object.__new__(cdx.Inventory)))
        self.refuses(lambda: cdx.compare(load(), object.__new__(cdx.Inventory)))

    def test_scope_serial_empty_inventory_and_no_removal_authority(self):
        before = load()
        self.refuses(lambda: cdx.compare(before, cdx.import_inventory(before.original, scope='other')))
        self.refuses(lambda: cdx.compare(before, load(serialNumber='urn:uuid:12345678-1234-4234-8234-123456789abd')))
        result = cdx.compare(before, load(body(2, [])))
        self.assertEqual(len(result.changes), 2)
        self.assertEqual(result.removal_meaning, 'absent_from_supplied_candidate_only')
        self.assertEqual(result.completeness, 'unknown')


if __name__ == '__main__':
    unittest.main()

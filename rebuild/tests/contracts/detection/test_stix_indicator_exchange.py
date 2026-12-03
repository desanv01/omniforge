"""Invented passive Indicator bundles only; no live destinations or actions."""
from copy import deepcopy
from dataclasses import FrozenInstanceError
from hashlib import sha256
import json
import unittest
from infra.detection import stix_indicator_exchange as sx

T0, T1, T2 = ('2026-12-03T00:00:00.000Z', '2026-12-03T01:00:00.000Z', '2026-12-03T02:00:00.000Z')
SOURCE = 'identity--12345678-1234-4234-8234-123456789abc'
SCOPE = sx.VerifiedFeedScope('invented-feed', SOURCE)


def indicator(index=1, pattern="[ipv4-addr:value = '192.0.2.18']", **changes):
    value = dict(type='indicator', spec_version='2.1', id=f'indicator--12345678-1234-4234-8234-{index:012d}',
                 created_by_ref=SOURCE, created=T0, modified=T0, pattern=pattern, pattern_type='stix',
                 pattern_version='2.1', valid_from=T0, revoked=False)
    value.update(changes)
    return value


def bundle(items=None):
    value = dict(type='bundle', id='bundle--87654321-1234-4234-8234-123456789abc')
    if items != []:
        value['objects'] = [indicator()] if items is None else items
    return value


def load(items=None, as_of=T1):
    return sx.import_bundle(json.dumps(bundle(items)).encode(), verified_scope=SCOPE, as_of=as_of)


class ExchangeTests(unittest.TestCase):
    def refuses(self, operation):
        with self.assertRaisesRegex(sx.ExchangeError, '^stix_indicator_exchange_refused$') as caught:
            operation()
        self.assertIsNone(caught.exception.__context__)

    def test_omitted_objects_empty_roundtrip_and_explicit_empty_refusal(self):
        raw = json.dumps(bundle([])).encode()
        value = sx.import_bundle(raw, verified_scope=SCOPE, as_of=T1)
        self.assertEqual(value.indicators, ())
        exported = sx.export_bundle(value)
        self.assertEqual(json.loads(exported), bundle([]))
        self.assertNotIn('objects', json.loads(exported))
        self.assertEqual(sx.export_bundle(sx.import_bundle(exported, verified_scope=SCOPE, as_of=T1)), exported)
        self.assertEqual(value.source_sha256, sha256(raw).hexdigest())
        self.assertEqual(value.metadata()['source_coverage'], 'unknown')
        invalid = dict(bundle([]), objects=[])
        self.refuses(lambda: sx.import_bundle(json.dumps(invalid).encode(), verified_scope=SCOPE, as_of=T1))

    def test_three_patterns_exact_roundtrip_provenance_and_confidence(self):
        items = [indicator(), indicator(2, "[domain-name:value = 'portal.synthetic.test']", confidence=35),
                 indicator(3, "[file:hashes.'SHA-256' = '" + 'a' * 64 + "']", valid_until=T2)]
        original = json.dumps(bundle(items), indent=2).encode()
        value = sx.import_bundle(original, verified_scope=SCOPE, as_of=T1)
        normalized = sx.export_bundle(value)
        self.assertEqual(json.loads(normalized), json.loads(original))
        again = sx.import_bundle(normalized, verified_scope=SCOPE, as_of=T1)
        self.assertEqual(sx.export_bundle(again), normalized)
        self.assertEqual(value.source_sha256, sha256(original).hexdigest())
        self.assertNotEqual(value.source_sha256, again.source_sha256)
        metadata = value.metadata()
        self.assertEqual([item['kind'] for item in metadata['indicators']], ['ipv4', 'domain', 'sha256'])
        self.assertIsNone(metadata['indicators'][0]['confidence'])
        self.assertEqual(metadata['indicators'][1]['confidence'], 35)
        self.assertEqual(metadata['authority'], 'not_established')
        self.assertEqual(metadata['source_coverage'], 'unknown')
        with self.assertRaises(FrozenInstanceError):
            value.indicators[0].revoked = True

    def test_version_change_removal_and_revocation_kept_distinct(self):
        before = load([indicator(), indicator(2)])
        after = load([indicator(modified=T1, revoked=True), indicator(3)], T2)
        result = sx.compare(before, after)
        self.assertEqual(result.disposition, 'compared_supplied_snapshots')
        self.assertEqual([item.change for item in result.changes],
                         ['object_revision_changed', 'absent_in_supplied_candidate', 'added_in_supplied_candidate'])
        self.assertEqual(result.changes[0].candidate_state, 'supplied_revoked')
        self.assertEqual(result.removal_meaning, 'absent_in_supplied_candidate_only')
        self.refuses(lambda: sx.compare(after, load([indicator(modified=T2)], '2026-12-03T03:00:00.000Z')))

    def test_stale_replay_same_observation_and_object_conflict(self):
        before = load()
        self.assertEqual(sx.compare(before, before).disposition, 'exact_replay')
        self.assertEqual(sx.compare(load(as_of=T2), before).disposition, 'stale_snapshot')
        conflict = load([indicator(confidence=99)])
        self.assertEqual(sx.compare(before, conflict).disposition, 'conflicting_same_observation')
        self.refuses(lambda: sx.compare(before, load([indicator(confidence=99)], T2)))
        stale = sx.compare(load([indicator(modified=T1)]), load(as_of=T2))
        self.assertEqual((stale.disposition, stale.changes), ('stale_object_revision', ()))
        self.refuses(lambda: sx.compare(before, load([indicator(created=T1, modified=T1)], T2)))

    def test_as_of_validity_expiration_and_empty_not_deletion(self):
        value = load([indicator(valid_from=T1, valid_until=T2)], T0)
        self.assertEqual(value.indicators[0].state(T0), 'not_yet_valid')
        self.assertEqual(value.indicators[0].state(T1), 'within_supplied_validity')
        self.assertEqual(value.indicators[0].state(T2), 'expired_at_as_of')
        result = sx.compare(load(), load([], T2))
        self.assertEqual(result.changes[0].change, 'absent_in_supplied_candidate')
        self.assertEqual(result.source_coverage, 'unknown')

    def test_duplicate_ids_contradictions_and_closed_profile(self):
        for items in ([indicator(), indicator()], [indicator(), indicator(modified=T1)],
                      [indicator(extra='PRIVATE')], [indicator(confidence=True)],
                      [indicator(valid_until=T0)], [indicator(created_by_ref='identity--other')],
                      [indicator(pattern="[ipv4-addr:value = '192.0.2.018']")],
                      [indicator(pattern="[domain-name:value = 'UPPER.test']")],
                      [indicator(pattern="[ipv4-addr:value = '192.0.2.18' OR ipv4-addr:value = '192.0.2.19']")]):
            self.refuses(lambda items=items: load(items))
        duplicate = b'{"type":"bundle","type":"bundle"}'
        self.refuses(lambda: sx.import_bundle(duplicate, verified_scope=SCOPE, as_of=T1))

    def test_bounds_context_forgery_and_no_ambient_time(self):
        for raw in (b'', b'PRIVATE malformed', bytes(sx.MAX_BYTES + 1), b'[[[[[]]]]]'):
            self.refuses(lambda raw=raw: sx.import_bundle(raw, verified_scope=SCOPE, as_of=T1))
        self.refuses(lambda: load([indicator()] * 1001))
        self.refuses(lambda: sx.import_bundle(json.dumps(bundle()).encode(), verified_scope=SCOPE, as_of=None))
        self.refuses(lambda: sx.export_bundle(object.__new__(sx.Snapshot)))
        self.refuses(lambda: sx.compare(load(), object.__new__(sx.Snapshot)))
        other = sx.import_bundle(json.dumps(bundle()).encode(),
                                 verified_scope=sx.VerifiedFeedScope('other-feed', SOURCE), as_of=T2)
        self.refuses(lambda: sx.compare(load(), other))


if __name__ == '__main__':
    unittest.main()

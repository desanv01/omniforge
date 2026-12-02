"""Synthetic supplied receipts only, no rule execution or event parser."""
from dataclasses import FrozenInstanceError
import json
import unittest

from packages.contracts.detection import dataset_manifest as dm, metrics
from packages.contracts.detection.event_provenance import EventProvenance


def event(name, raw=b'SYNTHETIC_PRIVATE_A', **changes):
    values = dict(source_id='synthetic-source', event_id=name, mapping_version='mapping-v1',
                  original_bytes=raw, event_timestamp=None, ingest_timestamp='2026-12-02T00:00:00Z')
    values.update(changes)
    return EventProvenance(**values)


def build(events=(), memberships=(), labels=(), **changes):
    args = dict(version='dataset-v1', label_revision='labels-v1', events=events,
                memberships=memberships, labels=labels)
    args.update(changes)
    return dm.build(**args)


class ManifestTests(unittest.TestCase):
    def refuses(self, **args):
        with self.assertRaisesRegex(dm.ManifestError, '^invalid_dataset_manifest$') as caught:
            build(**args)
        self.assertIsNone(caught.exception.__context__)

    def test_canonical_counts_metadata_and_immutability(self):
        a, b = event('one'), event('two', b'SYNTHETIC_PRIVATE_B')
        members = (dm.Membership(a.identity, 'tuning'), dm.Membership(b.identity, 'held_out'))
        labels = (metrics.Label(a.identity, 'positive'),)
        result = build((a, b), members, labels)
        self.assertEqual(result, build((b, a), tuple(reversed(members)), labels))
        self.assertEqual(result.counts, dm.Counts(2, 1, 1, 1, 0, 1))
        self.assertEqual(len(result.digest), 64)
        self.assertEqual(result.digest, build((b, a), tuple(reversed(members)), labels).digest)
        projection = result.projection()
        text = json.dumps(projection)
        for secret in ('SYNTHETIC_PRIVATE', 'original_bytes', 'synthetic-source', 'mapping-v1'):
            self.assertNotIn(secret, text)
        self.assertEqual({x.input_sha256 for x in result.entries}, {a.sha256, b.sha256})
        with self.assertRaises(FrozenInstanceError):
            result.entries[0].split = 'held_out'
        projection['version'] = 'changed'
        self.assertEqual(result.version, 'dataset-v1')

    def test_context_and_label_changes_change_identity(self):
        a = event('one')
        member = (dm.Membership(a.identity, 'tuning'),)
        result = build((a,), member)
        for changes in (dict(version='dataset-v2'), dict(label_revision='labels-v2'),
                        dict(labels=(metrics.Label(a.identity, 'negative'),)),
                        dict(memberships=(dm.Membership(a.identity, 'held_out'),))):
            args = dict(events=(a,), memberships=member)
            args.update(changes)
            self.assertNotEqual(result.digest, build(**args).digest)
        b = event('one', ingest_timestamp='2026-12-02T00:01:00Z')
        self.assertNotEqual(result.digest, build((b,), (dm.Membership(b.identity, 'tuning'),)).digest)

    def test_exact_input_cross_split_overlap_and_within_split_repeat(self):
        a, b = event('one'), event('two')
        self.refuses(events=(a, b), memberships=(dm.Membership(a.identity, 'tuning'),
                                               dm.Membership(b.identity, 'held_out')))
        result = build((a, b), (dm.Membership(a.identity, 'tuning'), dm.Membership(b.identity, 'tuning')))
        self.assertEqual(result.counts.total, 2)

    def test_duplicate_conflicting_and_foreign_bindings(self):
        a, conflict = event('one'), event('one', b'OTHER')
        for events in ((a, a), (a, conflict)):
            self.refuses(events=events)
        member = dm.Membership(a.identity, 'tuning')
        for memberships in ((), (member, member), (dm.Membership('0' * 64, 'tuning'),),
                            (dm.Membership(a.identity, 'other'),)):
            self.refuses(events=(a,), memberships=memberships)
        for labels in ((metrics.Label('0' * 64, 'positive'),),
                       (metrics.Label(a.identity, 'positive'),) * 2):
            self.refuses(events=(a,), memberships=(member,), labels=labels)

    def test_forged_objects_and_bounds_fixed_refusals(self):
        for kind, args in ((EventProvenance, 'events'), (dm.Membership, 'memberships'),
                           (metrics.Label, 'labels')):
            self.refuses(**{args: (object.__new__(kind),)})
        for args in (dict(events=[]), dict(events=(None,) * (dm.MAX_EVENTS + 1)),
                     dict(version='bad\ud800'), dict(label_revision='bad\n')):
            self.refuses(**args)
        events = tuple(event(str(i), b'x' * (2 * 1024 * 1024)) for i in range(5))
        self.refuses(events=events)
        a = event('forged')
        object.__setattr__(a, 'sha256', '0' * 64)
        # Derived fields are recomputed using the shipped constructor.
        original = event('forged')
        result = build((a,), (dm.Membership(original.identity, 'tuning'),))
        self.assertEqual(result.entries[0].input_sha256, original.sha256)

    def test_empty_and_explicit_unknown(self):
        self.assertEqual(build().counts, dm.Counts(0, 0, 0, 0, 0, 0))
        a = event('one')
        self.assertEqual(build((a,), (dm.Membership(a.identity, 'tuning'),)).digest,
                         build((a,), (dm.Membership(a.identity, 'tuning'),),
                               (metrics.Label(a.identity, 'unknown'),)).digest)


if __name__ == '__main__':
    unittest.main()

"""Bounded supplied synthetic bytes; no acquisition or service invocation."""
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import sys
import traceback
import unittest


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
try:
    from packages.contracts.detection import event_provenance as p
finally:
    sys.path.pop(0)


def event(**changes):
    values = dict(source_id='synthetic-source', event_id='event-1', mapping_version='mapping-1',
                  original_bytes=b'\xef\xbb\xbf{ "message": "synthetic" }\r\n',
                  event_timestamp='2026-12-01T14:30:02.123400+08:00',
                  ingest_timestamp='2026-12-01T06:31:00Z')
    values.update(changes)
    return p.EventProvenance(**values)


class EventProvenanceProof(unittest.TestCase):
    def test_exact_bytes_hash_and_two_separate_observed_instants(self):
        value = event()
        self.assertEqual(value.original_bytes, b'\xef\xbb\xbf{ "message": "synthetic" }\r\n')
        self.assertEqual(value.sha256, hashlib.sha256(value.original_bytes).hexdigest())
        self.assertEqual(value.byte_count, len(value.original_bytes))
        self.assertEqual(value.event_time.original, '2026-12-01T14:30:02.123400+08:00')
        self.assertEqual(value.event_time.offset, '+08:00')
        self.assertEqual(value.event_time.utc, datetime(2026, 12, 1, 6, 30, 2, 123400, tzinfo=timezone.utc))
        self.assertEqual(value.ingest_time.utc, datetime(2026, 12, 1, 6, 31, tzinfo=timezone.utc))
        self.assertEqual(value.ingest_time.offset, 'Z')
        self.assertEqual(value.event_time.provenance, 'supplied')
        self.assertEqual(value.ingest_time.provenance, 'supplied')
        self.assertNotEqual(value.sha256, hashlib.sha256(value.original_bytes.strip()).hexdigest())

    def test_absent_event_time_is_unknown_not_ingest_time_or_malformed(self):
        value = event(event_timestamp=None)
        self.assertEqual((value.event_time.original, value.event_time.offset, value.event_time.utc,
                          value.event_time.provenance), (None, None, None, 'unknown'))
        self.assertIsNotNone(value.ingest_time.utc)
        for missing in (None, ''):
            with self.assertRaisesRegex(p.EventProvenanceError, '^invalid_ingest_timestamp$'):
                event(ingest_timestamp=missing)
        with self.assertRaisesRegex(p.EventProvenanceError, '^invalid_event_timestamp$'):
            event(event_timestamp='')

    def test_offset_rollovers_and_original_lexemes_are_preserved(self):
        value = event(event_timestamp='2026-12-01T00:15:00+05:30',
                      ingest_timestamp='2026-11-30T23:15:00-02:00')
        self.assertEqual(value.event_time.utc.isoformat(), '2026-11-30T18:45:00+00:00')
        self.assertEqual(value.ingest_time.utc.isoformat(), '2026-12-01T01:15:00+00:00')
        self.assertEqual(value.event_time.offset, '+05:30')
        zero = event(event_timestamp='2026-12-01T06:30:02.1234+00:00')
        zulu = replace(zero, event_timestamp='2026-12-01T06:30:02.1234Z')
        self.assertEqual(zero.event_time.utc, zulu.event_time.utc)
        self.assertNotEqual(zero.event_time.original, zulu.event_time.original)
        self.assertNotEqual(zero.identity, zulu.identity)

    def test_malformed_or_unrepresentable_times_fail_safely(self):
        invalid = ('PRIVATE_TIME', '2026-12-01T12:00:00', '2026-12-01',
                   '2026-12-01 12:00:00Z', '2026-02-30T12:00:00Z',
                   '2026-12-01T12:00:60Z', '2026-12-01T12:00:00+24:00',
                   '2026-12-01T12:00:00+00:60', '2026-12-01T12:00:00-00:00',
                   '2026-12-01T12:00:00.1234567Z', '2026-12-01T12:00:00Z\n',
                   '２０２６-12-01T12:00:00Z', '0001-01-01T00:00:00+01:00',
                   '9999-12-31T23:59:59-01:00', True, 1, b'2026-12-01T12:00:00Z')
        for role in ('event', 'ingest'):
            for lexeme in invalid:
                with self.subTest(role=role, lexeme=repr(lexeme)):
                    try:
                        event(**{role + '_timestamp': lexeme})
                    except p.EventProvenanceError as error:
                        self.assertEqual(str(error), 'invalid_' + role + '_timestamp')
                        self.assertIsNone(error.__context__)
                        self.assertIsNone(error.__cause__)
                        self.assertNotIn('PRIVATE_TIME', ''.join(traceback.format_exception(error)))
                    else:
                        self.fail('Invalid time produced a successful provenance receipt')

    def test_bytes_are_bounded_immutable_and_not_decoded_or_parsed(self):
        arbitrary = b'\x00\xff\xfe\r\n'
        self.assertEqual(event(original_bytes=arbitrary).original_bytes, arbitrary)
        maximum = event(original_bytes=b'x' * p.MAX_ORIGINAL_BYTES)
        self.assertEqual(maximum.byte_count, p.MAX_ORIGINAL_BYTES)
        for value in (b'', b'x' * (p.MAX_ORIGINAL_BYTES + 1)):
            with self.assertRaisesRegex(p.EventProvenanceError, '^original_size_invalid$'):
                event(original_bytes=value)
        for value in ('text', bytearray(b'x'), memoryview(b'x'), None):
            with self.assertRaisesRegex(p.EventProvenanceError, '^original_must_be_bytes$'):
                event(original_bytes=value)
        receipt = event()
        with self.assertRaises(FrozenInstanceError): receipt.sha256 = 'forged'
        with self.assertRaises(FrozenInstanceError): receipt.event_time.utc = None
        with self.assertRaises(TypeError): p.EventProvenance(**dict(
            source_id='s', event_id='e', mapping_version='m', original_bytes=b'x',
            event_timestamp=None, ingest_timestamp='2026-12-01T00:00:00Z', sha256='forged'))

    def test_stable_event_source_mapping_and_exact_metadata_bind_receipt(self):
        value = event()
        self.assertEqual(value.identity, event().identity)
        for changes in (dict(source_id='other-source'), dict(event_id='other-event'),
                        dict(mapping_version='mapping-2'), dict(original_bytes=b'different'),
                        dict(event_timestamp=None), dict(ingest_timestamp='2026-12-01T06:31:01Z')):
            with self.subTest(changes=changes):
                other = replace(value, **changes)
                self.assertNotEqual(value.identity, other.identity)
        # Identity is an immutable observation receipt; time order does not prove lateness.
        earlier_ingest = replace(value, ingest_timestamp='2026-11-30T00:00:00Z')
        self.assertLess(earlier_ingest.ingest_time.utc, earlier_ingest.event_time.utc)

    def test_identifier_scalars_are_strict_and_supplementary_unicode_is_valid(self):
        for name in ('source_id', 'event_id', 'mapping_version'):
            for invalid in ('', ' padded', 'control\n', '\ud83d\ude80', '\ud83d', 4, True):
                with self.subTest(field=name, value=repr(invalid)):
                    with self.assertRaisesRegex(p.EventProvenanceError, '^invalid_identity$'):
                        event(**{name: invalid})
            self.assertEqual(getattr(event(**{name: '\U0001f680'}), name), '\U0001f680')


if __name__ == '__main__':
    unittest.main()

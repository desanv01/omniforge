"""Supplied synthetic journal DTOs; no repository, executor or service."""
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path
import sys
import unittest
from uuid import UUID


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
try:
    from packages.contracts.investigation import run_timeline as t
    from services.api.runs.contracts import RunEvent
finally:
    sys.path.pop(0)


RUN = UUID(int=1)
ATTEMPT = UUID(int=2)
NOW = datetime(2026, 12, 1, 14, 0, tzinfo=timezone(timedelta(hours=8)))


def event(sequence=1, kind='queued', **changes):
    fields = dict(run_id=RUN, sequence=sequence, type=kind, attempt_id=None,
                  occurred_at=NOW, payload={'message': 'PRIVATE_PAYLOAD'}, schema_version=1)
    fields.update(changes)
    # Construct original DTO normally; malformed-metadata cases use model_copy
    # explicitly because the projection must not trust an already-created DTO.
    return RunEvent(**fields)


def project(events, **changes):
    return t.project_timeline(RUN, events, after_sequence=changes.get('after', 0),
                              has_more=changes.get('more', False))


class TimelineProof(unittest.TestCase):
    def test_original_order_vocabulary_attempt_and_explicit_time_projection(self):
        supplied = (event(), event(2, 'running', attempt_id=ATTEMPT),
                    event(3, 'lease_renewed', attempt_id=ATTEMPT))
        result = project(supplied)
        self.assertEqual(result.run_id, str(RUN))
        self.assertEqual(tuple(x.sequence for x in result.entries), (1, 2, 3))
        self.assertEqual(tuple(x.event_type for x in result.entries), ('queued', 'running', 'lease_renewed'))
        self.assertEqual(result.entries[1].attempt_id, str(ATTEMPT))
        self.assertIsNone(result.entries[0].attempt_id)
        self.assertEqual(result.entries[0].occurred_at_original, '2026-12-01T14:00:00+08:00')
        self.assertEqual(result.entries[0].occurred_at_utc, '2026-12-01T06:00:00Z')
        self.assertEqual(result.next_after, 3)
        self.assertEqual(result.authority, 'supplied_metadata_only')

    def test_terminal_and_cleanup_labels_cannot_close_partial_snapshot(self):
        supplied = (event(6, 'succeeded', attempt_id=ATTEMPT), event(7, 'cleanup_received', attempt_id=ATTEMPT))
        result = project(supplied, after=5, more=True)
        self.assertTrue(result.partial)
        self.assertTrue(result.entries[0].terminal_looking_label)
        self.assertTrue(result.entries[1].cleanup_label)
        self.assertEqual(result.entries[1].event_type, 'cleanup_received')
        self.assertTrue(project(supplied, after=5, more=False).partial)
        self.assertTrue(project((event(1, 'failed'),), more=True).partial)
        self.assertNotIn('run_state', result.canonical_json())
        self.assertNotIn('cleanup_verified', result.canonical_json())

    def test_payload_is_never_read_copied_or_part_of_identity(self):
        class UnreadablePayload:
            def __iter__(self): raise AssertionError('payload accessed')
            def __repr__(self): raise AssertionError('payload repr accessed')
        original = event()
        baseline = project((original,))
        original.payload['message'] = 'DIFFERENT_PRIVATE_CONTENT'
        self.assertEqual(baseline, project((original,)))
        hostile = original.model_copy(update={'payload': UnreadablePayload()})
        self.assertEqual(baseline.identity, project((hostile,)).identity)
        self.assertNotIn('PRIVATE', baseline.canonical_json())
        with self.assertRaises(FrozenInstanceError): baseline.entries[0].sequence = 99

    def test_wrong_run_duplicates_skips_reversal_and_bad_cursors_refuse(self):
        with self.assertRaisesRegex(t.TimelineError, '^wrong_run$'):
            project((event(run_id=UUID(int=3)),))
        for supplied, after in (((event(), event()), 0), ((event(), event(3)), 0),
                                ((event(2), event()), 0), ((event(),), 1)):
            with self.assertRaisesRegex(t.TimelineError, '^noncontiguous_sequence$'):
                project(supplied, after=after)
        for value in (True, -1, 2**63, '0'):
            with self.assertRaisesRegex(t.TimelineError, '^invalid_sequence_bound$'):
                project((), after=value)
        for value in (0, 'false', None):
            with self.assertRaisesRegex(t.TimelineError, '^invalid_partiality$'):
                project((), more=value)

    def test_empty_window_and_exact_bounds_keep_supplied_partiality(self):
        self.assertFalse(project(()).partial)
        empty = project((), after=10, more=True)
        self.assertTrue(empty.partial)
        self.assertEqual((empty.after_sequence, empty.next_after), (10, 10))
        last = project((event(t.MAX_SEQUENCE),), after=t.MAX_SEQUENCE - 1)
        self.assertEqual(last.next_after, t.MAX_SEQUENCE)
        with self.assertRaises(t.TimelineError): project((event(),) * (t.MAX_EVENTS + 1))
        with self.assertRaises(t.TimelineError): project([])

    def test_malformed_constructed_dto_metadata_is_not_trusted(self):
        cases = ({'sequence': True}, {'sequence': 0}, {'sequence': 2**63},
                 {'schema_version': True}, {'type': 'PRIVATE_SECRET'}, {'attempt_id': 'not-uuid'},
                 {'occurred_at': NOW.replace(tzinfo=None)}, {'occurred_at': 'PRIVATE_TIME'})
        for change in cases:
            with self.subTest(change=change):
                with self.assertRaises(t.TimelineError): project((event().model_copy(update=change),))
        with self.assertRaises(t.TimelineError): project((object(),))
        with self.assertRaisesRegex(t.TimelineError, '^invalid_event_metadata$'):
            project((RunEvent.model_construct(payload={}),))
        malformed = object.__new__(UUID)
        object.__setattr__(malformed, 'int', True)
        with self.assertRaisesRegex(t.TimelineError, '^invalid_uuid$'):
            project((event().model_copy(update={'attempt_id': malformed}),))
        with self.assertRaisesRegex(t.TimelineError, '^invalid_uuid$'):
            t.project_timeline(UUID(int=0), (), after_sequence=0, has_more=False)

    def test_clock_skew_keeps_sequence_order_without_reinterpreting_state(self):
        later = event(1, 'running', attempt_id=ATTEMPT)
        earlier = event(2, 'interrupted', attempt_id=ATTEMPT, occurred_at=NOW - timedelta(hours=2))
        result = project((later, earlier))
        self.assertEqual(result.entries[0].sequence, 1)
        self.assertGreater(result.entries[0].occurred_at_utc, result.entries[1].occurred_at_utc)
        self.assertEqual(result.entries[1].event_type, 'interrupted')

    def test_changing_timezone_is_resolved_once_into_consistent_fixed_snapshot(self):
        class ChangingTimezone(tzinfo):
            calls = 0
            def utcoffset(self, value):
                self.calls += 1
                return timedelta(hours=8 if self.calls == 1 else 9)
            def dst(self, value):
                return timedelta(0)
        supplied_timezone = ChangingTimezone()
        supplied_time = datetime(2026, 12, 1, 14, tzinfo=supplied_timezone)
        supplied = event().model_copy(update={'occurred_at': supplied_time})
        result = project((supplied,)).entries[0]
        self.assertEqual(supplied_timezone.calls, 1)
        self.assertEqual(result.occurred_at_original, '2026-12-01T14:00:00+08:00')
        self.assertEqual(result.occurred_at_utc, '2026-12-01T06:00:00Z')
        self.assertEqual(datetime.fromisoformat(result.occurred_at_original).astimezone(timezone.utc),
                         datetime.fromisoformat(result.occurred_at_utc))
        overflow = datetime(1, 1, 1, tzinfo=timezone(timedelta(hours=1)))
        with self.assertRaisesRegex(t.TimelineError, '^invalid_timestamp$'):
            project((event().model_copy(update={'occurred_at': overflow}),))

    def test_canonical_output_is_repeatable_and_metadata_changes_identity(self):
        result = project((event(),))
        self.assertEqual(result.canonical_json(), project((event(),)).canonical_json())
        self.assertEqual(result.identity, project((event(),)).identity)
        self.assertNotEqual(result.identity, project((event(),), more=True).identity)
        self.assertNotEqual(result.identity, project((event(kind='canceled'),)).identity)
        self.assertNotEqual(result.identity, project((event(attempt_id=ATTEMPT),)).identity)


if __name__ == '__main__':
    unittest.main()

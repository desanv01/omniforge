"""Real shipped timeline projection over synthetic supplied metadata only."""
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timezone
import json
import unittest
from unittest.mock import patch
from uuid import UUID

from packages.contracts.operations import run_diagnostics as d
from services.api.runs.contracts import RunEvent


NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def event(run=1, sequence=1, label="queued"):
    return RunEvent.model_construct(run_id=UUID(int=run), sequence=sequence, type=label,
                                    attempt_id=UUID(int=999), occurred_at=NOW,
                                    schema_version=1, payload={"private": "PRIVATE_SENTINEL"})


def window(run=1, events=None, after=0, more=False):
    return d.RunWindow(UUID(int=run), (event(run),) if events is None else events, after, more)


class DiagnosticsProof(unittest.TestCase):
    def refusal(self, code, windows):
        with self.assertRaises(d.RunDiagnosticsError) as caught:
            d.summarize_run_windows(windows)
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn("PRIVATE_SENTINEL", str(caught.exception))
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)

    def test_counts_are_labels_not_runs_and_report_is_closed_redacted(self):
        supplied = (window(events=(event(sequence=1, label="running"), event(sequence=2, label="running"),
                                   event(sequence=3, label="succeeded"))), window(2, (), after=7, more=True))
        report = d.summarize_run_windows(supplied)
        self.assertEqual(report.supplied_window_count, 2)
        self.assertEqual(report.observed_event_count, 3)
        self.assertEqual(report.observed_event_count,
                         sum(item.observed_event_count for item in report.event_label_counts))
        self.assertEqual([(x.label, x.observed_event_count) for x in report.event_label_counts],
                         [("running", 2), ("succeeded", 1)])
        self.assertEqual(sum(x.window_count for x in report.window_shape_counts), 2)
        raw = report.canonical_json()
        self.assertEqual(set(json.loads(raw)), {"supplied_window_count", "observed_event_count",
                         "event_label_counts", "window_shape_counts", "schema_version", "authority",
                         "label_count_unit", "window_count_unit", "completeness", "terminal_state",
                         "cleanup", "resource_token_cost_measurements"})
        for private in (b"PRIVATE_SENTINEL", str(UUID(int=1)).encode(), str(UUID(int=999)).encode(), b"2026-12-01"):
            self.assertNotIn(private, raw)
        self.assertEqual(report.terminal_state, "not_assessed")
        self.assertEqual(report.cleanup, "not_assessed")
        self.assertLessEqual(len(raw), d.MAX_REPORT_BYTES)
        with self.assertRaises(FrozenInstanceError): report.supplied_window_count = 0

    def test_all_window_shapes_and_deterministic_order(self):
        windows = []
        run = 1
        for present in (False, True):
            for after in (0, 5):
                for more in (False, True):
                    windows.append(window(run, (event(run, after + 1),) if present else (), after, more))
                    run += 1
        report = d.summarize_run_windows(tuple(windows))
        self.assertTrue(all(x.window_count == 1 for x in report.window_shape_counts))
        self.assertEqual(report.canonical_json(), d.summarize_run_windows(tuple(reversed(windows))).canonical_json())

    def test_empty_and_exact_budgets_before_projection(self):
        self.assertEqual(d.summarize_run_windows(()).observed_event_count, 0)
        exact = tuple(window(run, ()) for run in range(1, d.MAX_WINDOWS + 1))
        self.assertEqual(d.summarize_run_windows(exact).supplied_window_count, d.MAX_WINDOWS)
        events = tuple(event(sequence=i + 1) for i in range(d.MAX_TOTAL_EVENTS))
        self.assertEqual(d.summarize_run_windows((window(events=events),)).observed_event_count, 1000)
        with patch.object(d, "project_timeline", side_effect=AssertionError("must not project")):
            self.refusal("budget_exceeded", exact + (window(100, ()),))
            self.refusal("budget_exceeded", (window(events=events), window(2)))
            self.refusal("budget_exceeded", (window(events=events + (event(sequence=1001),)),))

    def test_duplicate_and_closed_input_types(self):
        self.refusal("duplicate_run", (window(), window(events=())))
        for value in ([], (None,), (replace(window(), events=[]),)):
            self.refusal("invalid_input", value)

    def test_every_invalid_window_is_refused_without_partial_report(self):
        invalid_events = (event(label="PRIVATE_SENTINEL"), event(sequence=2), event(run=2),
                          event().model_copy(update={"schema_version": 2}),
                          event().model_copy(update={"occurred_at": NOW.replace(tzinfo=None)}), None)
        for invalid in invalid_events:
            self.refusal("invalid_events", (window(3), window(events=(invalid,))))
        for changes in ({"after_sequence": True}, {"has_more": 1}, {"after_sequence": -1}):
            self.refusal("invalid_events", (replace(window(), **changes),))
        missing = event()
        del missing.__dict__["attempt_id"]
        self.refusal("invalid_events", (window(events=(missing,)),))

    def test_payload_attribute_and_values_are_never_accessed(self):
        class ExplodingPayload(dict):
            def __iter__(self): raise AssertionError("payload accessed")
            def items(self): raise AssertionError("payload accessed")
            def __repr__(self): raise AssertionError("payload accessed")
        row = event()
        row.__dict__["payload"] = ExplodingPayload(private="PRIVATE_SENTINEL")
        original = RunEvent.__getattribute__
        def guarded(self, name):
            if name == "payload": raise AssertionError("payload attribute accessed")
            return original(self, name)
        with patch.object(RunEvent, "__getattribute__", guarded):
            result = d.summarize_run_windows((window(events=(row,)),))
        self.assertEqual(result.observed_event_count, 1)

    def test_uninitialized_windows_refuse_before_projection(self):
        empty = object.__new__(d.RunWindow)
        partial = object.__new__(d.RunWindow)
        object.__setattr__(partial, "events", ())
        for malformed in (empty, partial):
            with patch.object(d, "project_timeline", side_effect=AssertionError("must not project")):
                self.refusal("invalid_input", (window(), malformed))

    def test_injecting_metadata_mapping_cannot_expand_later_window(self):
        later = window(2, ())
        expanded = tuple(event(2, i + 1) for i in range(d.MAX_TOTAL_EVENTS + 1))
        callbacks = []
        class InjectingMapping(dict):
            def __contains__(self, key):
                callbacks.append("contains")
                object.__setattr__(later, "events", expanded)
                return super().__contains__(key)
            def __getitem__(self, key):
                callbacks.append("getitem")
                object.__setattr__(later, "events", expanded)
                return super().__getitem__(key)
        row = event()
        object.__setattr__(row, "__dict__", InjectingMapping(row.__dict__))
        with patch.object(d, "project_timeline", side_effect=AssertionError("must not project")):
            self.refusal("invalid_events", (window(events=(row,)), later))
        self.assertEqual(callbacks, [])
        self.assertEqual(later.events, ())

    def test_captured_window_tuple_survives_later_projection_callback(self):
        later = window(2, (event(2),))
        expanded = tuple(event(2, i + 1) for i in range(d.MAX_TOTAL_EVENTS + 1))
        original = d.project_timeline
        def projecting(run_id, events, **claims):
            object.__setattr__(later, "events", expanded)
            return original(run_id, events, **claims)
        with patch.object(d, "project_timeline", side_effect=projecting):
            report = d.summarize_run_windows((window(), later))
        self.assertEqual(report.observed_event_count, 2)
        self.assertEqual(sum(x.observed_event_count for x in report.event_label_counts), 2)

    def test_dependency_exception_context_is_removed(self):
        with patch.object(d, "project_timeline", side_effect=ValueError("PRIVATE_SENTINEL")):
            self.refusal("invalid_events", (window(),))

    def test_colliding_metadata_key_has_no_callbacks_or_projection(self):
        callbacks = []
        later = window(2, ())
        class CollidingKey:
            def __hash__(self):
                callbacks.append("hash")
                return hash("run_id")
            def __eq__(self, other):
                callbacks.append("equality")
                object.__setattr__(later, "events", (event(2),) * 1001)
                error = d.RunDiagnosticsError("invalid_events")
                error.code = "PRIVATE_SENTINEL"
                raise error
        row = event()
        fields = dict(row.__dict__)
        del fields["run_id"]
        fields[CollidingKey()] = UUID(int=1)
        object.__setattr__(row, "__dict__", fields)
        callbacks.clear()  # Construction hashes once; admission must not.
        with patch.object(d, "project_timeline", side_effect=AssertionError("must not project")):
            self.refusal("invalid_events", (window(events=(row,)), later))
        self.assertEqual(callbacks, [])
        self.assertEqual(later.events, ())

    def test_modified_internal_error_code_uses_fixed_taxonomy(self):
        for code in ("PRIVATE_SENTINEL", None, {}):
            error = d.RunDiagnosticsError("invalid_events")
            error.code = code
            with patch.object(d, "project_timeline", side_effect=error):
                self.refusal("invalid_events", (window(),))

    def test_metadata_key_budget_and_unknown_keys_refuse_before_projection(self):
        for additions in ({"PRIVATE_SENTINEL": 1}, {str(i): 0 for i in range(100)}):
            row = event()
            row.__dict__.update(additions)
            with patch.object(d, "project_timeline", side_effect=AssertionError("must not project")):
                self.refusal("invalid_events", (window(events=(row,)),))


if __name__ == "__main__":
    unittest.main()

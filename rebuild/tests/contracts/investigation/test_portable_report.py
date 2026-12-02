"""In-memory timeline/evidence composition; no journal, files or live services."""
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timezone
import hashlib
import json
import unittest
from unittest.mock import patch
from uuid import UUID

from packages.contracts.evidence.models import Artifact, Location
from packages.contracts.investigation import portable_report as p
from services.api.runs.contracts import RunEvent


NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)


def event(run=1, sequence=1, label="queued"):
    return RunEvent.model_construct(run_id=UUID(int=run), sequence=sequence, type=label,
        attempt_id=UUID(int=2), occurred_at=NOW, payload={"secret": "PRIVATE_PAYLOAD"}, schema_version=1)


def window(run=1, events=None, after=0, more=False, refs=()):
    return p.RunReportWindow(UUID(int=run), (event(run),) if events is None else events, after, more, refs)


def evidence(number=10, content=b"private evidence\x00", kind="bytes", start=0, end=None):
    digest = hashlib.sha256(content).hexdigest()
    artifact = Artifact(id=UUID(int=number + 1000), sha256=digest, bytes=len(content), path="blobs/" + digest)
    location = Location(id=UUID(int=number), association_id=UUID(int=100), sha256=digest,
                        kind=kind, start=start, end=len(content) if end is None else end,
                        encoding="utf-8" if kind == "lines" else None)
    return p.EvidenceInput(location, artifact, content)


class PortableReportProof(unittest.TestCase):
    def refuse(self, windows, supplied=(), code=None):
        with self.assertRaises(p.PortableReportError) as caught:
            p.compose_portable_report(windows, supplied)
        if code: self.assertEqual(caught.exception.code, code)
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn("PRIVATE", str(caught.exception))

    def test_portable_verified_missing_unverified_and_limits_are_explicit(self):
        verified = evidence()
        unverified = replace(evidence(11), original_bytes=None)
        refs = (UUID(int=10), UUID(int=11), UUID(int=12))
        report = p.compose_portable_report((window(events=(event(label="succeeded"),), more=True, refs=refs),),
                                           (verified, unverified))
        self.assertEqual([x.status for x in report.evidence],
                         ["verified_supplied_bytes", "supplied_unverified", "missing"])
        self.assertTrue(report.partial_windows)
        self.assertTrue(report.unresolved_evidence)
        self.assertEqual(report.claim_verification, "not_performed")
        self.assertEqual(report.cleanup, "not_inferred_from_labels_or_absence")
        self.assertEqual(report.windows[0].reference_relationship, "caller_supplied_not_attested")
        raw = report.canonical_json()
        self.assertNotIn(b"PRIVATE_PAYLOAD", raw)
        self.assertNotIn(verified.original_bytes, raw)
        self.assertEqual(json.loads(raw)["windows"][0]["timeline"]["entries"][0]["event_type"], "succeeded")
        self.assertLessEqual(len(raw), p.MAX_REPORT_BYTES)
        self.assertEqual(report.identity, hashlib.sha256(b"omniforge-portable-run-report-v1\x00" + raw).hexdigest())
        with self.assertRaises(FrozenInstanceError): report.partial_windows = False

    def test_deterministic_window_evidence_and_reference_order(self):
        first, second = evidence(), evidence(11)
        windows = (window(3, refs=(UUID(int=11), UUID(int=10))), window(1, (), after=5))
        report = p.compose_portable_report(windows, (first, second))
        reordered = (replace(windows[0], location_ids=tuple(reversed(windows[0].location_ids))), windows[1])
        self.assertEqual(report, p.compose_portable_report(tuple(reversed(reordered)), (second, first)))
        self.assertEqual(report.canonical_json(), p.compose_portable_report(windows, (first, second)).canonical_json())

    def test_empty_and_terminal_cleanup_labels_do_not_attest_state(self):
        empty = p.compose_portable_report(())
        self.assertFalse(empty.partial_windows)
        self.assertEqual(empty.journal_completeness, "not_attested_caller_boundaries_only")
        rows = (event(label="succeeded"), event(sequence=2, label="cleanup_received"))
        report = p.compose_portable_report((window(events=rows),))
        self.assertTrue(report.windows[0].timeline.entries[-1].cleanup_label)
        self.assertEqual(report.terminal_state, "not_inferred_from_labels")
        self.assertEqual(report.association_relationships, "not_attested")

    def test_line_and_byte_extent_verification(self):
        item = evidence(content=b"one\r\ntwo\n", kind="lines", start=1, end=2)
        self.assertEqual(p.compose_portable_report((), (item,)).evidence[0].status, "verified_supplied_bytes")
        invalid = replace(item, location=item.location.model_copy(update={"end": 3}))
        self.refuse((), (invalid,), "invalid_evidence")
        binary = evidence(content=b"\xff\n", kind="lines", start=1, end=1)
        self.refuse((), (binary,))
        item = evidence()
        self.refuse((), (replace(item, original_bytes=b"wrong"),), "invalid_evidence")
        self.refuse((), (replace(item, location=item.location.model_copy(update={"end": 999})),), "invalid_evidence")
        self.refuse((), (replace(item, artifact=None),), "invalid_evidence")
        declared = replace(item, artifact=None, original_bytes=None)
        self.assertEqual(p.compose_portable_report((), (declared,)).evidence[0].status, "supplied_unverified")

    def test_window_validation_no_partial_result(self):
        self.refuse((window(), window()), code="invalid_window")
        for bad in (event(label="PRIVATE_UNKNOWN"), event(sequence=2), event(run=7),
                    event().model_copy(update={"schema_version": True}), None):
            self.refuse((window(events=(bad,)),))
        self.refuse((window(refs=(UUID(int=10), UUID(int=10))),), code="invalid_evidence")
        self.refuse((object.__new__(p.RunReportWindow),))
        self.refuse([], code="invalid_input")

    def test_payload_and_colliding_dict_callbacks_are_not_accessed(self):
        row = event()
        class Payload(dict):
            def items(self): raise AssertionError("PRIVATE_PAYLOAD")
            def __iter__(self): raise AssertionError("PRIVATE_PAYLOAD")
        row.__dict__["payload"] = Payload()
        original = RunEvent.__getattribute__
        def guarded(self, name):
            if name == "payload": raise AssertionError("PRIVATE_PAYLOAD")
            return original(self, name)
        with patch.object(RunEvent, "__getattribute__", guarded):
            self.assertEqual(len(p.compose_portable_report((window(events=(row,)),)).windows), 1)
        calls = []
        class Collision:
            def __hash__(self): return hash("run_id")
            def __eq__(self, other):
                calls.append(True)
                raise ValueError("PRIVATE_COLLISION")
        fields = dict(row.__dict__)
        del fields["run_id"]
        fields[Collision()] = UUID(int=1)
        object.__setattr__(row, "__dict__", fields)
        self.refuse((window(events=(row,)),))
        self.assertEqual(calls, [])

    def test_exact_event_window_location_and_report_bounds(self):
        exact = tuple(window(run, ()) for run in range(1, p.MAX_WINDOWS + 1))
        self.assertEqual(len(p.compose_portable_report(exact).windows), p.MAX_WINDOWS)
        self.refuse(exact + (window(100, ()),), code="limit_exceeded")
        rows = tuple(event(sequence=i + 1) for i in range(p.MAX_EVENTS))
        self.assertEqual(len(p.compose_portable_report((window(events=rows),)).windows[0].timeline.entries), p.MAX_EVENTS)
        with patch.object(p, "project_timeline", side_effect=AssertionError("must not project")):
            self.refuse((window(events=rows + (event(sequence=1001),)),), code="limit_exceeded")
        refs = tuple(UUID(int=i + 100) for i in range(p.MAX_LOCATIONS))
        self.assertEqual(len(p.compose_portable_report((window(events=(), refs=refs),)).evidence), p.MAX_LOCATIONS)
        self.refuse((window(events=(), refs=refs + (UUID(int=999),)),), code="limit_exceeded")
        report = p.compose_portable_report((window(),))
        size = len(report.canonical_json())
        with patch.object(p, "MAX_REPORT_BYTES", size):
            self.assertEqual(p.compose_portable_report((window(),)), report)
        with patch.object(p, "MAX_REPORT_BYTES", size - 1):
            self.refuse((window(),), code="report_limit")

    def test_exact_evidence_byte_budgets_and_invalid_metadata(self):
        content = b"a" * p.MAX_EVIDENCE_BYTES
        items = tuple(evidence(i + 10, content) for i in range(4))
        self.assertEqual(len(p.compose_portable_report((), items).evidence), 4)
        self.refuse((), items + (evidence(20, b"x"),), "limit_exceeded")
        self.refuse((), (evidence(21, content + b"x"),), "limit_exceeded")
        self.refuse((), (items[0], items[0]), "invalid_evidence")
        self.refuse((), (replace(items[0], artifact=items[0].artifact.model_copy(update={"sha256": "0" * 64})),))
        self.refuse((), (replace(items[0], location=items[0].location.model_copy(update={"kind": "PRIVATE_KIND"})),))


if __name__ == "__main__":
    unittest.main()

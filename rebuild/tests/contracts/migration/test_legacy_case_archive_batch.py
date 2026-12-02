"""Fake trusted ports only; supplied synthetic records, no DB or file acquisition."""
from dataclasses import FrozenInstanceError, replace
import hashlib
import json
import traceback
import unittest
from unittest.mock import patch
from uuid import UUID

from infra.migration import legacy_case_archive_batch as b
from packages.contracts.migration.legacy_case import project_legacy_case
from services.api.migration_archive_apply import LegacyCaseApplyOutcome

STAMP = "2026-12-02T00:00:00Z"


def record(number=1, size=None):
    raw = json.dumps({"id": str(number), "title": "PRIVATE_TITLE", "question": "PRIVATE_QUESTION",
                      "created_at": STAMP, "extra": "PRIVATE_BODY"}, separators=(",", ":")).encode()
    if size:
        raw += b" " * (size - len(raw))
    return b.LegacyCaseExport("synthetic", str(number), STAMP, raw)


def receipt(kwargs, status="applied", replayed=False):
    p = project_legacy_case(**kwargs)
    return LegacyCaseApplyOutcome(status, replayed, p.candidate.id, UUID(int=100 + int(kwargs["source_id"])),
                                 UUID(int=200 + int(kwargs["source_id"])), p.original_sha256,
                                 len(p.original_bytes), p.mapping_version, p.unmapped_fields,
                                 p.unassessed_state, kwargs["source_system"], kwargs["source_id"])


class BatchProof(unittest.TestCase):
    def test_order_metadata_and_repeat_replay(self):
        calls, seen = [], set()
        def port(**kwargs):
            calls.append(kwargs["source_id"])
            replayed = kwargs["source_id"] in seen
            seen.add(kwargs["source_id"])
            return receipt(kwargs, replayed=replayed)
        supplied = (record(2), record(1))
        first = b.apply_legacy_case_archive_batch(supplied, apply_port=port)
        second = b.apply_legacy_case_archive_batch(supplied, apply_port=port)
        self.assertEqual(calls, ["2", "1", "2", "1"])
        self.assertEqual([x.status for x in first.items], ["applied", "applied"])
        self.assertEqual([x.replayed for x in first.items], [False, False])
        self.assertEqual([x.replayed for x in second.items], [True, True])
        self.assertEqual([x.association_id for x in first.items], [x.association_id for x in second.items])
        self.assertFalse(first.atomic)
        self.assertFalse(first.complete)
        self.assertEqual(first.cutover, "not_attested")
        self.assertNotIn(b"PRIVATE", first.canonical_json())
        self.assertNotIn(supplied[0].original_bytes, first.canonical_json())
        with self.assertRaises(FrozenInstanceError):
            first.stop_reason = "changed"

    def test_whole_admission_before_any_callback(self):
        calls = []
        def port(**kwargs):
            calls.append(kwargs)
            return receipt(kwargs)
        invalids = [(), [record()], (record(), record()), (record(), replace(record(2), original_bytes=b"bad")),
                    (record(), replace(record(2), source_id="PRIVATE_INVALID")),
                    (record(), replace(record(2), original_bytes=record(2).original_bytes.replace(b"PRIVATE_TITLE", b"\\u0000"))),
                    (record(), object.__new__(b.LegacyCaseExport)),
                    tuple(record(i) for i in range(1, 18))]
        for supplied in invalids:
            with self.subTest(count=len(supplied)), self.assertRaises(b.BatchAdmissionError) as caught:
                b.apply_legacy_case_archive_batch(supplied, apply_port=port)
            self.assertEqual(calls, [])
            self.assertIsNone(caught.exception.__cause__)
            self.assertIsNone(caught.exception.__context__)
            self.assertNotIn("PRIVATE", "".join(traceback.format_exception(caught.exception)))

    def test_destination_collision_and_all_bytes_preflight(self):
        calls = []
        first = project_legacy_case(record().original_bytes, source_system="synthetic", source_id="1", created_at=STAMP)
        second = project_legacy_case(record(2).original_bytes, source_system="synthetic", source_id="2", created_at=STAMP)
        second = replace(second, candidate=replace(second.candidate, id=first.candidate.id))
        with patch.object(b, "project_legacy_case", side_effect=(first, second)):
            with self.assertRaises(b.BatchAdmissionError):
                b.apply_legacy_case_archive_batch((record(), record(2)), apply_port=lambda **kw: calls.append(kw))
        self.assertEqual(calls, [])
        with patch.object(b, "project_legacy_case", side_effect=AssertionError("must not project")):
            with self.assertRaises(b.BatchAdmissionError):
                b.apply_legacy_case_archive_batch((record(size=b.MAX_TOTAL_BYTES),), apply_port=lambda **kw: calls.append(kw))
        self.assertEqual(calls, [])

    def test_exact_bounds(self):
        calls = []
        def port(**kwargs):
            calls.append(kwargs)
            return receipt(kwargs)
        exact = tuple(record(i, b.MAX_TOTAL_BYTES // b.MAX_CASES) for i in range(1, b.MAX_CASES + 1))
        result = b.apply_legacy_case_archive_batch(exact, apply_port=port)
        self.assertEqual(len(calls), b.MAX_CASES)
        self.assertLessEqual(len(result.canonical_json()), b.MAX_REPORT_BYTES)
        calls.clear()
        with self.assertRaises(b.BatchAdmissionError):
            b.apply_legacy_case_archive_batch(exact[:-1] + (record(16, len(exact[-1].original_bytes) + 1),), apply_port=port)
        self.assertEqual(calls, [])
        large = (record(1, b.MAX_EXPORT_BYTES),)
        self.assertEqual(b.apply_legacy_case_archive_batch(large, apply_port=port).items[0].bytes, b.MAX_EXPORT_BYTES)
        calls.clear()
        with self.assertRaises(b.BatchAdmissionError):
            b.apply_legacy_case_archive_batch((record(1, b.MAX_EXPORT_BYTES + 1),), apply_port=port)
        self.assertEqual(calls, [])

    def test_pending_stops_and_replay_reaches_remaining_items(self):
        calls = []
        def pending(**kwargs):
            calls.append(kwargs["source_id"])
            return receipt(kwargs, "pending", True)
        result = b.apply_legacy_case_archive_batch((record(), record(2)), apply_port=pending)
        self.assertEqual(calls, ["1"])
        self.assertEqual(result.stop_reason, "pending_item")
        self.assertEqual([(x.status, x.replayed) for x in result.items], [("pending", True), ("not_attempted", None)])
        later = b.apply_legacy_case_archive_batch((record(), record(2)), apply_port=lambda **kw: receipt(kw, replayed=True))
        self.assertEqual([x.status for x in later.items], ["applied", "applied"])
        self.assertEqual(result.items[0].status, "pending")

    def test_interruption_and_failure_keep_prior_receipt_no_retry(self):
        for error in (RuntimeError("PRIVATE_TOKEN"), KeyboardInterrupt("PRIVATE_CONTROL")):
            calls = []
            def port(**kwargs):
                calls.append(kwargs["source_id"])
                if len(calls) == 2:
                    raise error
                return receipt(kwargs)
            result = b.apply_legacy_case_archive_batch((record(), record(2), record(3)), apply_port=port)
            self.assertEqual(calls, ["1", "2"])
            self.assertEqual([x.status for x in result.items], ["applied", "uncertain", "not_attempted"])
            self.assertNotIn(b"PRIVATE", result.canonical_json())
            self.assertFalse(result.complete)
            self.assertIsNone(result.items[1].association_id)

    def test_invalid_receipt_cannot_advance_or_reflect_payload(self):
        mutations = [lambda r: None, lambda r: {"PRIVATE": "PRIVATE_TOKEN"},
                     lambda r: replace(r, status="PRIVATE_STATUS"), lambda r: replace(r, replayed=1),
                     lambda r: replace(r, case_id=UUID(int=999)), lambda r: replace(r, sha256="0" * 64),
                     lambda r: replace(r, source_system="other"), lambda r: replace(r, bytes=True),
                     lambda r: replace(r, artifact_id=UUID(int=0)), lambda r: object.__new__(LegacyCaseApplyOutcome)]
        for mutate in mutations:
            calls = []
            def port(**kwargs):
                calls.append(kwargs)
                return mutate(receipt(kwargs))
            result = b.apply_legacy_case_archive_batch((record(), record(2)), apply_port=port)
            self.assertEqual(len(calls), 1)
            self.assertEqual([x.status for x in result.items], ["uncertain", "not_attempted"])
            self.assertIn(result.stop_reason, ("invalid_port_receipt", "port_failure"))
            self.assertNotIn(b"PRIVATE", result.canonical_json())


if __name__ == "__main__":
    unittest.main()

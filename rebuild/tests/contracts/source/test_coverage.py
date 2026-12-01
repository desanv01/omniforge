"""Synthetic supplied coverage declarations only; no analysis method executes."""
from dataclasses import FrozenInstanceError, replace
import hashlib
import json
import traceback
import unittest
from unittest.mock import patch
from uuid import UUID

from packages.contracts.evidence.models import Provenance
from packages.contracts.source import coverage, snapshot as source


METHOD = coverage.PassiveMethod("synthetic-passive", "v1")


def snapshot(count=5):
    content = b"PRIVATE_SYNTHETIC_BODY\x00\xff"
    files = tuple(source.SourceFileInput("file" + str(i).zfill(2), content,
                  hashlib.sha256(content).hexdigest(), len(content)) for i in range(count))
    return source.build_source_snapshot(source.SourceTreeRequest(Provenance(
        source_system="synthetic", source_entity="source_tree", source_id="fixture",
        migration_version="v1"), files))


def row(value, index=0, status="processed", reason=None, references=()):
    member = value.files[index]
    return coverage.CoverageRow(value.snapshot_sha256, member.path, member.sha256, member.bytes,
                                status, coverage.REASONS[status][0] if reason is None else reason, references)


def reference(value, index=0, start=0, end=1):
    member = value.files[index]
    return coverage.ByteReference(value.snapshot_sha256, member.path, member.sha256, member.bytes, start, end)


def build(value, rows=(), method=METHOD, expected=None):
    return coverage.build_coverage(value, expected_snapshot_sha256=(
        value.snapshot_sha256 if expected is None else expected), method=method, rows=rows)


class CoverageTests(unittest.TestCase):
    def refuses(self, code, value, rows=(), **changes):
        with self.assertRaises(coverage.SourceCoverageError) as caught:
            build(value, rows, **changes)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), coverage.MESSAGES[code])
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertNotIn("PRIVATE_SYNTHETIC", "".join(traceback.format_exception(caught.exception)))

    def test_all_statuses_missing_rows_counts_and_metadata_only_immutable_output(self):
        value = snapshot()
        rows = (row(value, 0, references=(reference(value),)), row(value, 1, "skipped"),
                row(value, 2, "unsupported"), row(value, 3, "failed"))
        before = value.metadata()
        with patch("builtins.open", side_effect=AssertionError("No acquisition")), \
             patch("os.open", side_effect=AssertionError("No acquisition")), \
             patch("socket.socket", side_effect=AssertionError("No network")), \
             patch("subprocess.Popen", side_effect=AssertionError("No execution")):
            result = build(value, rows)
        metadata = result.metadata()
        self.assertEqual(metadata["counts"], {status: 1 for status in coverage.REASONS})
        self.assertEqual(result.rows[-1].status, "unreported")
        self.assertEqual(metadata["declared_processed_member_bytes"], value.files[0].bytes)
        self.assertFalse(metadata["all_supplied_paths_reported"])
        self.assertFalse(metadata["all_supplied_paths_declared_processed"])
        for field in ("repository_completeness", "analysis_completeness", "findings"):
            self.assertEqual(metadata[field], "unverified")
        self.assertEqual(metadata["method_execution"], "not_attested")
        self.assertNotIn("PRIVATE_SYNTHETIC_BODY", json.dumps(metadata))
        self.assertFalse(any(type(getattr(result, name)) is bytes for name in result.__dataclass_fields__))
        self.assertEqual(value.metadata(), before)
        with self.assertRaises(FrozenInstanceError):
            result.coverage_sha256 = "other"
        with self.assertRaises(FrozenInstanceError):
            result.rows[0].status = "failed"
        metadata["rows"][0]["references"][0]["start"] = 99
        self.assertEqual(result.metadata()["rows"][0]["references"][0]["start"], 0)

    def test_deterministic_order_identity_and_explicit_unreported_equivalence(self):
        value = snapshot(2)
        refs = (reference(value, start=2, end=4), reference(value, start=0, end=1))
        a = row(value, 0, references=refs)
        b = row(value, 1, "skipped", reason="method_limit")
        first = build(value, (a, b))
        second = build(value, (b, replace(a, references=refs[::-1])))
        self.assertEqual(first, second)
        self.assertEqual(build(value), build(value, tuple(row(value, i, "unreported") for i in range(2))))
        self.assertNotEqual(first.coverage_sha256, build(value, (a, b), method=replace(METHOD, version="v2")).coverage_sha256)
        self.assertNotEqual(first.coverage_sha256, build(value, (replace(a, references=()), b)).coverage_sha256)
        self.assertTrue(first.metadata()["all_supplied_paths_reported"])
        self.assertFalse(first.metadata()["all_supplied_paths_declared_processed"])

    def test_empty_and_fully_declared_processed_sets_do_not_attest_complete_analysis(self):
        empty = build(snapshot(0))
        self.assertEqual(empty.rows, ())
        self.assertFalse(empty.metadata()["all_supplied_paths_declared_processed"])
        self.assertEqual(empty.metadata()["supplied_member_bytes"], 0)
        value = snapshot()
        full = build(value, tuple(row(value, i) for i in range(5)))
        self.assertTrue(full.metadata()["all_supplied_paths_declared_processed"])
        self.assertEqual(full.metadata()["analysis_completeness"], "unverified")

    def test_method_and_row_shape_status_reason_duplicate_and_contradiction_refusals(self):
        value = snapshot()
        a = row(value)
        for method in (None, "scanner", replace(METHOD, method_id="bad/path"),
                       replace(METHOD, version="x" * 101), replace(METHOD, version=True)):
            self.refuses("invalid_method", value, method=method)
        for rows in ([a], (None,), (a, a), (a, replace(a, status="failed", reason="analysis_failed")), (a,) * 65):
            self.refuses("invalid_rows", value, rows)
        for changes in ({"status": "complete"}, {"status": True}, {"reason": "PRIVATE_SYNTHETIC_REASON"},
                        {"status": "failed", "reason": "declared_processed"}, {"reason": "x" * 100000}):
            self.refuses("invalid_status", value, (replace(a, **changes),))

    def test_exact_snapshot_path_digest_and_original_length_binding(self):
        value = snapshot()
        a = row(value)
        for expected in ("0" * 64, value.snapshot_sha256.upper(), True):
            self.refuses("stale_snapshot", value, (a,), expected=expected)
        for changes in ({"snapshot_sha256": "0" * 64}, {"path": "missing"}, {"path": "FILE00"},
                        {"member_sha256": "0" * 64}, {"member_bytes": a.member_bytes + 1},
                        {"member_bytes": True}, {"path": "x" * 100000}):
            self.refuses("invalid_context", value, (replace(a, **changes),))

    def test_optional_exact_half_open_reference_bounds_and_excluded_content(self):
        value = snapshot()
        a, ref = row(value), reference(value)
        for changes in ({"snapshot_sha256": "0" * 64}, {"path": value.files[1].path},
                        {"member_sha256": "0" * 64}, {"member_bytes": True}, {"start": True},
                        {"start": -1}, {"end": ref.member_bytes + 1}, {"end": 0}, {"end": 1.0}):
            self.refuses("invalid_reference", value, (replace(a, references=(replace(ref, **changes),)),))
        for refs in ([ref], (None,), (ref, ref), (ref,) * 9):
            self.refuses("invalid_reference", value, (replace(a, references=refs),))
        self.refuses("invalid_reference", value, (row(value, status="failed", references=(ref,)),))
        # Overlapping distinct references are allowed; they are identifiers, not byte coverage counters.
        admitted = build(value, (replace(a, references=(ref, replace(ref, end=3))),))
        self.assertEqual(len(admitted.rows[0].references), 2)

    def test_snapshot_admission_refuses_forgery_before_unsafe_serialization(self):
        value = snapshot()
        calls = []
        class Poison:
            def __deepcopy__(self, memo):
                calls.append("deepcopy")
                raise AssertionError("PRIVATE_SYNTHETIC_HOOK")

            def __str__(self):
                calls.append("str")
                raise AssertionError("PRIVATE_SYNTHETIC_HOOK")
        poison = Poison()
        forged = (replace(value, integrity="x" * 100000),
                  replace(value, capture=replace(value.capture, captured_at=poison)),
                  replace(value, provenance=replace(value.provenance, source_revision=poison)),
                  replace(value, files=(replace(value.files[0], path=poison),) + value.files[1:]))
        for candidate in forged:
            with patch.object(source, "_canonical") as canonical, patch.object(source, "asdict") as asdict:
                self.refuses("invalid_snapshot", candidate)
                canonical.assert_not_called()
                asdict.assert_not_called()
        self.assertEqual(calls, [])
        for candidate in (replace(value, snapshot_sha256="0" * 64), replace(value, schema_version=True),
                          replace(value, blobs=value.blobs * 2),
                          replace(value, blobs=(replace(value.blobs[0], content=b"wrong"),))):
            self.refuses("invalid_snapshot", candidate)
        malformed = object.__new__(UUID)
        object.__setattr__(malformed, "int", True)
        self.refuses("invalid_snapshot", replace(value, id=malformed))

    def test_reference_report_caps_and_metadata_bound(self):
        value = snapshot(64)
        def rows(count):
            return tuple(row(value, i, references=tuple(reference(value, i, start=j, end=j + 1)
                          for j in range(count))) for i in range(64))
        result = build(value, rows(4))
        self.assertEqual(sum(len(row.references) for row in result.rows), coverage.MAX_REFERENCES)
        self.assertEqual(len(result.rows), coverage.MAX_ROWS)
        self.refuses("invalid_reference", value, rows(5))
        size = len(coverage._canonical(result.metadata()))
        with patch.object(coverage, "MAX_METADATA_BYTES", size):
            self.assertEqual(build(value, rows(4)), result)
        with patch.object(coverage, "MAX_METADATA_BYTES", size - 1):
            self.refuses("metadata_limit", value, rows(4))


if __name__ == "__main__":
    unittest.main()

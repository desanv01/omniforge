"""Synthetic exact registered ranges; no acquisition or interpretation of contents."""
from dataclasses import FrozenInstanceError, replace
import hashlib
import json
import traceback
import unittest
from unittest.mock import patch

from packages.contracts.evidence.models import Provenance
from packages.contracts.source import coverage, coverage_location as location, snapshot as source


def fixture():
    payloads = (("selected.bin", "αβ".encode() + b"\x00\xffPRIVATE_BODY\r\n"),
                ("unrelated-private-path.txt", b"unrelated"), ("empty", b""))
    request = source.SourceTreeRequest(Provenance(source_system="synthetic", source_entity="source_tree",
        source_id="fixture", migration_version="v1"), tuple(source.SourceFileInput(path, data,
        hashlib.sha256(data).hexdigest(), len(data)) for path, data in payloads))
    snapshot = source.build_source_snapshot(request)
    method = coverage.PassiveMethod("supplied-passive", "v1")
    member = next(member for member in snapshot.files if member.path == "selected.bin")
    def ref(start, end):
        return coverage.ByteReference(snapshot.snapshot_sha256, member.path, member.sha256, member.bytes, start, end)
    selected = coverage.CoverageRow(snapshot.snapshot_sha256, member.path, member.sha256, member.bytes,
                                    "processed", "declared_processed", (ref(0, 4), ref(4, 6), ref(2, 8)))
    other = next(member for member in snapshot.files if member.path == "unrelated-private-path.txt")
    skipped = coverage.CoverageRow(snapshot.snapshot_sha256, other.path, other.sha256, other.bytes,
                                  "skipped", "caller_excluded")
    rows = (selected, skipped)
    ledger = coverage.build_coverage(snapshot, expected_snapshot_sha256=snapshot.snapshot_sha256,
                                     method=method, rows=rows)
    return request, dict(expected_snapshot_sha256=snapshot.snapshot_sha256,
        expected_coverage_sha256=ledger.coverage_sha256, method=method, rows=rows,
        locator=location.RangeLocator(member.path, member.sha256, member.bytes, 0, 4)), payloads[0][1]


def resolve(request, arguments):
    return location.resolve_covered_range(request, **arguments)


class CoverageLocationTests(unittest.TestCase):
    def refuses(self, code, request, arguments):
        with self.assertRaises(location.CoverageLocationError) as caught:
            resolve(request, arguments)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), location.MESSAGES[code])
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn("PRIVATE_BODY", "".join(traceback.format_exception(caught.exception)))

    def test_exact_multibyte_binary_ranges_and_metadata_only_projection(self):
        request, arguments, data = fixture()
        with patch("builtins.open", side_effect=AssertionError("No acquisition")), \
             patch("os.open", side_effect=AssertionError("No acquisition")), \
             patch("socket.socket", side_effect=AssertionError("No network")), \
             patch("subprocess.Popen", side_effect=AssertionError("No execution")):
            first = resolve(request, arguments)
        self.assertEqual(first.range_sha256, hashlib.sha256("αβ".encode()).hexdigest())
        self.assertEqual(first.range_bytes, 4)
        self.assertEqual((first.start, first.end), (0, 4))
        binary = resolve(request, dict(arguments, locator=replace(arguments["locator"], start=4, end=6)))
        self.assertEqual(binary.range_sha256, hashlib.sha256(b"\x00\xff").hexdigest())
        self.assertEqual(binary.range_bytes, 2)
        cross = resolve(request, dict(arguments, locator=replace(arguments["locator"], start=2, end=8)))
        self.assertEqual(cross.range_sha256, hashlib.sha256(data[2:8]).hexdigest())
        metadata = first.metadata()
        encoded = json.dumps(metadata)
        self.assertNotIn("PRIVATE_BODY", encoded)
        self.assertNotIn("unrelated-private-path", encoded)
        self.assertEqual(metadata["observation"], "registered_supplied_bytes_matched")
        self.assertEqual(metadata["execution"], "not_performed")
        for key in ("findings", "analysis_completeness", "repository_completeness", "provenance_authenticity"):
            self.assertEqual(metadata[key], "unverified")
        self.assertEqual(metadata["authority"], "not_attested")
        with self.assertRaises(FrozenInstanceError):
            first.start = 1
        metadata["path"] = "other"
        self.assertEqual(first.metadata()["path"], "selected.bin")

    def test_reordering_rebuilds_identical_ledger_and_receipt(self):
        request, arguments, _ = fixture()
        expected = resolve(request, arguments)
        rows = arguments["rows"]
        reordered = (rows[1], replace(rows[0], references=rows[0].references[::-1]))
        self.assertEqual(resolve(replace(request, files=request.files[::-1]), dict(arguments, rows=reordered)), expected)
        self.assertEqual(expected.snapshot_sha256, arguments["expected_snapshot_sha256"])
        self.assertEqual(expected.coverage_sha256, arguments["expected_coverage_sha256"])

    def test_foreign_and_stale_snapshot_or_ledger_context(self):
        request, arguments, _ = fixture()
        for key in ("expected_snapshot_sha256", "expected_coverage_sha256"):
            for value in (True, "A" * 64, "x" * 100000):
                self.refuses("invalid_context", request, dict(arguments, **{key: value}))
        self.refuses("stale_snapshot", request, dict(arguments, expected_snapshot_sha256="0" * 64))
        self.refuses("stale_coverage", request, dict(arguments, expected_coverage_sha256="0" * 64))
        self.refuses("stale_coverage", request, dict(arguments, method=replace(arguments["method"], version="v2")))
        changed = (replace(arguments["rows"][0], references=arguments["rows"][0].references[:1]),
                   arguments["rows"][1])
        self.refuses("stale_coverage", request, dict(arguments, rows=changed))
        foreign = replace(request, provenance=Provenance(source_system="foreign", source_entity="source_tree",
            source_id="fixture", migration_version="v1"))
        self.refuses("stale_snapshot", foreign, arguments)

    def test_unregistered_sub_super_partial_and_foreign_member_slices(self):
        request, arguments, _ = fixture()
        locator = arguments["locator"]
        for start, end in ((0, 2), (0, 5), (1, 4), (6, 8)):
            self.refuses("unregistered_range", request, dict(arguments, locator=replace(locator, start=start, end=end)))
        for changes in ({"path": "missing"}, {"path": "SELECTED.bin"}, {"member_sha256": "0" * 64},
                        {"member_bytes": locator.member_bytes + 1}):
            self.refuses("unregistered_range", request, dict(arguments, locator=replace(locator, **changes)))
        other = arguments["rows"][1]
        self.refuses("unregistered_range", request, dict(arguments, locator=location.RangeLocator(
            other.path, other.member_sha256, other.member_bytes, 0, 1)))

    def test_closed_locator_types_bounds_and_non_scalar_hooks(self):
        request, arguments, _ = fixture()
        locator = arguments["locator"]
        for candidate in (None, {"path": locator.path}, replace(locator, path="x" * 241),
                          replace(locator, member_bytes=True), replace(locator, start=True),
                          replace(locator, end=4.0), replace(locator, start=-1), replace(locator, end=0),
                          replace(locator, end=locator.member_bytes + 1), replace(locator, member_sha256="A" * 64)):
            self.refuses("invalid_locator", request, dict(arguments, locator=candidate))
        calls = []
        class Poison:
            def __deepcopy__(self, memo):
                calls.append("deepcopy")
                raise AssertionError("PRIVATE_BODY")

            def __str__(self):
                calls.append("str")
                raise AssertionError("PRIVATE_BODY")
        for field in locator.__dataclass_fields__:
            self.refuses("invalid_locator", request, dict(arguments, locator=replace(locator, **{field: Poison()})))
        self.assertEqual(calls, [])

    def test_forged_rows_references_and_inconsistent_source_bytes_refuse(self):
        request, arguments, _ = fixture()
        selected, skipped = arguments["rows"]
        ref = selected.references[0]
        for changed in (replace(selected, references=(replace(ref, member_sha256="0" * 64),)),
                        replace(selected, references=(replace(ref, snapshot_sha256="0" * 64),)),
                        replace(selected, references=(replace(ref, member_bytes=True),)),
                        replace(selected, references=(replace(ref, end=999),)),
                        replace(selected, status="failed", reason="analysis_failed"),
                        replace(selected, member_bytes=selected.member_bytes + 1)):
            self.refuses("invalid_coverage", request, dict(arguments, rows=(changed, skipped)))
        self.refuses("invalid_coverage", request, dict(arguments, rows=(selected, selected)))
        changed_file = replace(request.files[0], content=b"inconsistent")
        self.refuses("invalid_snapshot", replace(request, files=(changed_file,) + request.files[1:]), arguments)
        self.refuses("invalid_snapshot", None, arguments)
        # A consistently re-hashed different request still cannot match the expected snapshot.
        different = b"different"
        changed_file = replace(request.files[0], content=different, expected_bytes=len(different),
                               expected_sha256=hashlib.sha256(different).hexdigest())
        self.refuses("stale_snapshot", replace(request, files=(changed_file,) + request.files[1:]), arguments)

    def test_uninitialized_exact_locator_slots_refuse_before_builders_without_context(self):
        request, arguments, _ = fixture()
        valid = arguments["locator"]
        fields = tuple(valid.__dataclass_fields__)
        # Wholly uninitialized, every partial prefix, and each independently
        # missing slot must refuse before either admission builder is called.
        selections = [fields[:count] for count in range(len(fields))]
        selections.extend(tuple(name for name in fields if name != omitted) for omitted in fields)
        for index, initialized in enumerate(selections):
            malformed = object.__new__(location.RangeLocator)
            for name in initialized:
                object.__setattr__(malformed, name, getattr(valid, name))
            with self.subTest(index=index), \
                 patch.object(source, "build_source_snapshot") as snapshot_builder, \
                 patch.object(coverage, "build_coverage") as coverage_builder:
                self.refuses("invalid_locator", request, dict(arguments, locator=malformed))
                snapshot_builder.assert_not_called()
                coverage_builder.assert_not_called()

    def test_omitted_unreported_or_unreferenced_processed_rows_cannot_resolve(self):
        request, arguments, _ = fixture()
        for rows in ((), (replace(arguments["rows"][0], references=()),)):
            snapshot = source.build_source_snapshot(request)
            ledger = coverage.build_coverage(snapshot, expected_snapshot_sha256=snapshot.snapshot_sha256,
                method=arguments["method"], rows=rows)
            self.refuses("unregistered_range", request, dict(arguments, rows=rows,
                         expected_coverage_sha256=ledger.coverage_sha256))

    def test_output_bound_and_source_bearing_dependency_errors_detach_context(self):
        request, arguments, _ = fixture()
        result = resolve(request, arguments)
        size = len(json.dumps(result.metadata(), sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii"))
        with patch.object(location, "MAX_METADATA_BYTES", size):
            self.assertEqual(resolve(request, arguments), result)
        with patch.object(location, "MAX_METADATA_BYTES", size - 1):
            self.refuses("metadata_limit", request, arguments)
        error = SyntaxError("PRIVATE_BODY", ("private", 1, 1, "PRIVATE_BODY"))
        with patch.object(source, "build_source_snapshot", side_effect=error):
            self.refuses("invalid_snapshot", request, arguments)
        error = UnicodeDecodeError("utf-8", b"PRIVATE_BODY\xff", 0, 1, "PRIVATE_BODY")
        with patch.object(coverage, "build_coverage", side_effect=error):
            self.refuses("invalid_coverage", request, arguments)


if __name__ == "__main__":
    unittest.main()

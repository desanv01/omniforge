"""Pure synthetic byte-range candidate projections without application or execution."""
from dataclasses import FrozenInstanceError, replace
import hashlib
import json
import traceback
import unittest
from unittest.mock import patch
from uuid import UUID

from packages.contracts.evidence.models import Provenance
from packages.contracts.source import remediation_preview as preview, snapshot as source


def snapshot(entries=(("config.txt", b"debug=true\nPRIVATE_SYNTHETIC_BODY", False),
                      ("tool.bin", b"\x00\xff\x80abc", True), ("empty", b"", False)), **changes):
    arguments = dict(provenance=Provenance(
        source_system="synthetic", source_entity="source_tree", source_id="fixture",
        source_commit="declared-commit", source_revision="declared-revision",
        source_schema_version="schema-v1", migration_version="mapping-v1"),
        files=tuple(source.SourceFileInput(path, data, hashlib.sha256(data).hexdigest(), len(data),
                                          executable=executable) for path, data, executable in entries),
        captured_at_original="2026-12-01T01:02:03+08:00")
    arguments.update(changes)
    return source.build_source_snapshot(source.SourceTreeRequest(**arguments))


def edit(value, path="config.txt", start=6, end=10, replacement=b"false"):
    member = next(member for member in value.files if member.path == path)
    return preview.ByteEdit(path, member.sha256, start, end, replacement)


def run(value, edits, expected=None):
    return preview.preview_remediation(value, expected_snapshot_sha256=(
        value.snapshot_sha256 if expected is None else expected), edits=edits)


class RemediationPreviewTests(unittest.TestCase):
    def refuses(self, code, value, edits, expected=None):
        with self.assertRaises(preview.RemediationPreviewError) as caught:
            run(value, edits, expected)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), preview.MESSAGES[code])
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertNotIn("PRIVATE_SYNTHETIC", "".join(traceback.format_exception(caught.exception)))

    def test_candidate_bytes_original_immutability_metadata_and_provenance(self):
        original = snapshot()
        before = original.metadata()
        claims = (edit(original), edit(original, "tool.bin", 1, 3, b"\x01"),
                  edit(original, "empty", 0, 0, b"new"))
        with patch("builtins.open", side_effect=AssertionError("No file acquisition")), \
             patch("os.open", side_effect=AssertionError("No file acquisition")), \
             patch("socket.socket", side_effect=AssertionError("No network")), \
             patch("subprocess.Popen", side_effect=AssertionError("No execution")):
            result = run(original, claims)
        self.assertEqual(original.metadata(), before)
        self.assertEqual(original.content_for("config.txt"), b"debug=true\nPRIVATE_SYNTHETIC_BODY")
        self.assertEqual(result.original, original)
        self.assertEqual(result.candidate.content_for("config.txt"), b"debug=false\nPRIVATE_SYNTHETIC_BODY")
        self.assertEqual(result.candidate.content_for("tool.bin"), b"\x00\x01abc")
        self.assertEqual(result.candidate.content_for("empty"), b"new")
        self.assertEqual([(member.path, member.executable) for member in original.files],
                         [(member.path, member.executable) for member in result.candidate.files])
        self.assertIsNone(result.candidate.provenance.source_commit)
        self.assertIsNone(result.candidate.provenance.source_revision)
        self.assertIsNone(result.candidate.capture.captured_at)
        self.assertEqual(result.candidate.provenance.source_id, original.provenance.source_id)
        self.assertEqual(result.candidate.provenance.source_schema_version, "schema-v1")
        self.assertEqual(result.candidate.provenance.migration_version, "mapping-v1")
        metadata = result.metadata()
        self.assertEqual(metadata["application"], "not_performed")
        self.assertEqual(metadata["candidate_provenance"]["parent_snapshot_sha256"], original.snapshot_sha256)
        self.assertNotIn("PRIVATE_SYNTHETIC_BODY", json.dumps(metadata))
        self.assertLess(len(source._canonical(metadata)), preview.MAX_PREVIEW_METADATA_BYTES)
        self.assertEqual([member.path for member in result.changed_members], ["config.txt", "empty", "tool.bin"])
        with self.assertRaises(FrozenInstanceError):
            result.edit_count = 0
        with self.assertRaises(FrozenInstanceError):
            result.changed_members[0].path = "other"
        metadata["changed_members"].clear()
        self.assertEqual(len(result.metadata()["changed_members"]), 3)

    def test_deterministic_original_offsets_adjacent_ranges_insert_delete_and_noop(self):
        original = snapshot((("one", b"abcdef", True),))
        first = edit(original, "one", 1, 2, b"LONG")
        second = edit(original, "one", 2, 4, b"")
        a, b = run(original, (first, second)), run(original, (second, first))
        self.assertEqual(a, b)
        self.assertEqual(a.candidate.content_for("one"), b"aLONGef")
        inserted = run(original, (edit(original, "one", 0, 0, b"start"),
                                  edit(original, "one", 6, 6, b"end")))
        self.assertEqual(inserted.candidate.content_for("one"), b"startabcdefend")
        noop = run(original, (edit(original, "one", 0, 6, b"abcdef"),))
        self.assertEqual(noop.changed_members, ())
        self.assertEqual(noop.original.tree_sha256, noop.candidate.tree_sha256)
        self.assertEqual(run(original, (edit(original, "one", 0, 6, b""),)).candidate.content_for("one"), b"")

    def test_expected_snapshot_and_member_context_are_required_exactly(self):
        original = snapshot()
        claim = edit(original)
        for expected in ("0" * 64, original.snapshot_sha256.upper(), True, "", original.tree_sha256):
            self.refuses("stale_snapshot", original, (claim,), expected)
        for changed in (replace(claim, path="missing"), replace(claim, path="CONFIG.txt"),
                        replace(claim, original_sha256="0" * 64), replace(claim, original_sha256=None)):
            self.refuses("stale_member", original, (changed,))
        newer = snapshot((("config.txt", b"changed", False),))
        self.refuses("stale_snapshot", newer, (claim,), original.snapshot_sha256)

    def test_missing_duplicate_overlapping_and_ambiguous_range_claims(self):
        original = snapshot((("one", b"abcdef", False),))
        a = edit(original, "one", 1, 4, b"x")
        for claims in ((), [a], None, (None,), (a,) * (preview.MAX_EDITS + 1)):
            self.refuses("invalid_edits", original, claims)
        for b in (a, edit(original, "one", 2, 5, b"z"), edit(original, "one", 1, 1, b"z"),
                  edit(original, "one", 2, 2, b"z"), edit(original, "one", 4, 4, b"z")):
            self.refuses("ambiguous_ranges", original, (a, b))
        insertion = edit(original, "one", 0, 0, b"x")
        self.refuses("ambiguous_ranges", original, (insertion, insertion))

    def test_range_types_and_bounds_are_concrete_byte_offsets(self):
        original = snapshot()
        claim = edit(original)
        for changes in ({"start": True}, {"end": 10.0}, {"start": -1}, {"start": 11, "end": 10},
                        {"end": 999}, {"replacement": bytearray(b"safe")}, {"replacement": "safe"},
                        {"replacement": memoryview(b"safe")}):
            self.refuses("invalid_range", original, (replace(claim, **changes),))

    def test_forged_snapshot_content_and_metadata_are_revalidated(self):
        original = snapshot()
        claim = edit(original)
        blob = original.blobs[0]
        changed_blob = replace(blob, content=b"wrong")
        cases = (replace(original, snapshot_sha256="0" * 64), replace(original, schema_version=True),
                 replace(original, id=str(original.id)), replace(original, files=original.files[::-1]),
                 replace(original, blobs=(changed_blob,) + original.blobs[1:]),
                 replace(original, blobs=original.blobs + (blob,)),
                 replace(original, capture=replace(original.capture, captured_at="wrong")),
                 replace(original, provenance=replace(original.provenance, source_id="foreign")),
                 replace(original, files=(replace(original.files[0], executable=1),) + original.files[1:]))
        for forged in cases:
            with self.subTest(kind=forged.snapshot_sha256):
                self.refuses("invalid_snapshot", forged, (claim,))
        malformed = object.__new__(UUID)
        object.__setattr__(malformed, "int", True)
        self.refuses("invalid_snapshot", replace(original, id=malformed), (claim,))

    def test_replacement_candidate_and_metadata_caps(self):
        original = snapshot()
        self.refuses("size_limit", original, (edit(original, replacement=b"x" * (preview.MAX_REPLACEMENT_BYTES + 1)),))
        full = b"x" * source.MAX_FILE_BYTES
        limit = snapshot((("full", full, False),))
        self.refuses("size_limit", limit, (edit(limit, "full", 0, 0, b"x"),))
        total = snapshot(tuple(("file" + str(i), full, False) for i in range(8)) + (("empty", b"", False),))
        self.refuses("size_limit", total, (edit(total, "empty", 0, 0, b"x"),))
        empty = snapshot(tuple(("file" + str(i), b"", False) for i in range(9)))
        self.refuses("size_limit", empty, tuple(edit(empty, "file" + str(i), 0, 0, full) for i in range(9)))
        claims = (edit(original),)
        size = len(source._canonical(run(original, claims).metadata()))
        with patch.object(preview, "MAX_PREVIEW_METADATA_BYTES", size):
            self.assertEqual(len(source._canonical(run(original, claims).metadata())), size)
        with patch.object(preview, "MAX_PREVIEW_METADATA_BYTES", size - 1):
            self.refuses("size_limit", original, claims)

    def test_forged_scalar_metadata_refuses_before_serialization_or_deepcopy(self):
        original = snapshot()
        claim = edit(original)
        calls = []
        class Poison:
            def __deepcopy__(self, memo):
                calls.append("deepcopy")
                raise AssertionError("PRIVATE_SYNTHETIC_HOOK")

            def __str__(self):
                calls.append("str")
                raise AssertionError("PRIVATE_SYNTHETIC_HOOK")

            def __eq__(self, other):
                calls.append("eq")
                raise AssertionError("PRIVATE_SYNTHETIC_HOOK")

            def __len__(self):
                calls.append("len")
                raise AssertionError("PRIVATE_SYNTHETIC_HOOK")
        poison = Poison()
        cases = []
        for name, bad in (("integrity", "x" * 100000), ("integrity", poison),
                          ("enumeration", poison), ("snapshot_sha256", poison),
                          ("tree_sha256", "x" * 100000), ("total_member_bytes", poison)):
            cases.append(replace(original, **{name: bad}))
        for name in ("captured_at", "captured_at_original", "captured_at_offset", "captured_at_provenance"):
            for bad in ("x" * 100000, poison):
                cases.append(replace(original, capture=replace(original.capture, **{name: bad})))
        cases.append(replace(original, capture=replace(original.capture, captured_at_provenance="forged")))
        for name in source.SourceProvenance.__dataclass_fields__:
            for bad in ("x" * 100000, poison):
                cases.append(replace(original, provenance=replace(original.provenance, **{name: bad})))
        for name in ("id", "path", "kind", "executable", "sha256", "bytes"):
            cases.append(replace(original, files=(replace(original.files[0], **{name: poison}),)
                                 + original.files[1:]))
        for name in ("id", "sha256", "bytes", "content"):
            cases.append(replace(original, blobs=(replace(original.blobs[0], **{name: poison}),)
                                 + original.blobs[1:]))
        for index, forged in enumerate(cases):
            with self.subTest(index=index), \
                 patch.object(source, "_canonical") as canonical, \
                 patch.object(source, "asdict") as source_asdict, \
                 patch.object(source.SourceSnapshot, "metadata") as raw_metadata:
                self.refuses("invalid_snapshot", forged, (claim,))
                canonical.assert_not_called()
                source_asdict.assert_not_called()
                raw_metadata.assert_not_called()
        self.assertEqual(calls, [])
        # UUID auxiliary metadata is discarded without copying its custom object.
        altered_id = object.__new__(UUID)
        object.__setattr__(altered_id, "int", original.id.int)
        object.__setattr__(altered_id, "is_safe", poison)
        admitted = run(replace(original, id=altered_id), (claim,))
        self.assertEqual(admitted.original, original)
        self.assertIsNot(admitted.original.id, altered_id)
        self.assertEqual(calls, [])

    def test_claim_count_bound_and_supplied_set_candidate_scope(self):
        original = snapshot((("one", b"x" * (preview.MAX_EDITS * 2), False),),
                            enumeration="asserted_complete_tree")
        claims = tuple(edit(original, "one", 2 * i, 2 * i + 1, b"y") for i in range(preview.MAX_EDITS))
        result = run(original, claims)
        self.assertEqual(result.edit_count, preview.MAX_EDITS)
        self.assertEqual(result.original.enumeration, "asserted_complete_tree")
        self.assertEqual(result.candidate.enumeration, "supplied_set")
        self.assertEqual(result.metadata()["tree_completeness"], "unverified")


if __name__ == "__main__":
    unittest.main()

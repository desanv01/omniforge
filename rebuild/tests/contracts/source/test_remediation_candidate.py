"""Detached candidate proof using supplied synthetic bytes only."""
from dataclasses import FrozenInstanceError, replace
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from infra.source import remediation_candidate as candidate
from packages.contracts.evidence.models import Provenance
from packages.contracts.source import remediation_preview as preview, snapshot as source


REVISION = "fixture-revision-1"
PATH = "settings/preferences.txt"
ORIGINAL_TEXT = b"\xef\xbb\xbftheme=light\r\nlayout=wide\nPRIVATE_SYNTHETIC_LABEL\r\n"
CANDIDATE_TEXT = b"\xef\xbb\xbftheme=dark\r\nlayout=compact\nPRIVATE_SYNTHETIC_LABEL\r\n"
BINARY = b"\x00\xff\x80\r\n"


def original_snapshot(revision=REVISION, text=ORIGINAL_TEXT):
    provenance = Provenance(source_system="synthetic", source_entity="source_tree", source_id="fixture",
                            source_commit="fixture-commit", source_revision=revision, migration_version="v1")
    files = tuple(source.SourceFileInput(path, content, sha256(content).hexdigest(), len(content))
                  for path, content in ((PATH, text), ("assets/sample.bin", BINARY), ("assets/copy.bin", BINARY)))
    return source.build_source_snapshot(source.SourceTreeRequest(
        provenance, files, captured_at_original="2026-12-08T09:00:00+08:00",
    ))


def byte_edits():
    digest = sha256(ORIGINAL_TEXT).hexdigest()
    return tuple(preview.ByteEdit(PATH, digest, ORIGINAL_TEXT.index(before),
                                  ORIGINAL_TEXT.index(before) + len(before), after)
                 for before, after in ((b"light", b"dark"), (b"wide", b"compact")))


class RemediationCandidateTests(unittest.TestCase):
    def setUp(self):
        self.original = original_snapshot()
        self.edits = byte_edits()
        self.reviewed = preview.preview_remediation(
            self.original, expected_snapshot_sha256=self.original.snapshot_sha256, edits=self.edits)

    def materialize(self, **overrides):
        request = dict(snapshot=self.original, expected_snapshot_sha256=self.original.snapshot_sha256,
                       expected_revision=REVISION, expected_candidate_snapshot_sha256=self.reviewed.candidate.snapshot_sha256,
                       edits=self.edits)
        return candidate.materialize_candidate(**(request | overrides))

    def refuses(self, error_type, code, **overrides):
        with self.assertRaises(error_type) as caught:
            self.materialize(**overrides)
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn("PRIVATE_SYNTHETIC", str(caught.exception))

    def test_supplied_snapshot_preview_and_detached_candidate_agree_end_to_end(self):
        before = self.original.metadata()
        with patch("builtins.open", side_effect=AssertionError("filesystem")), \
             patch("os.open", side_effect=AssertionError("filesystem")), \
             patch("socket.socket", side_effect=AssertionError("network")), \
             patch("subprocess.Popen", side_effect=AssertionError("execution")):
            result = self.materialize(edits=self.edits[::-1])
        self.assertEqual(result.snapshot, self.reviewed.candidate)
        self.assertEqual(result.snapshot.content_for(PATH), CANDIDATE_TEXT)
        self.assertEqual(result.snapshot.content_for("assets/sample.bin"), BINARY)
        self.assertEqual(result.snapshot.content_for("assets/copy.bin"), BINARY)
        self.assertEqual(len(result.snapshot.blobs), 2)
        self.assertEqual(self.original.content_for(PATH), ORIGINAL_TEXT)
        self.assertEqual(self.original.metadata(), before)
        self.assertEqual(result, self.materialize())
        self.assertEqual(result.manifest_sha256, sha256(result.manifest_json).hexdigest())

        manifest = json.loads(result.manifest_json)
        self.assertEqual((manifest["schema_version"], manifest["kind"]), (1, "source_remediation_candidate"))
        self.assertEqual(manifest["original"]["snapshot_sha256"], self.original.snapshot_sha256)
        self.assertEqual(manifest["original"]["source_revision"], REVISION)
        self.assertEqual(manifest["candidate"], self.reviewed.candidate.metadata())
        self.assertEqual(manifest["changed_members"], self.reviewed.metadata()["changed_members"])
        self.assertEqual(manifest["application"], "not_performed")
        self.assertEqual(manifest["execution"], "not_performed")
        self.assertEqual(manifest["remediation_effectiveness"], "unverified")
        self.assertNotIn(b"PRIVATE_SYNTHETIC_LABEL", result.manifest_json)
        self.assertNotIn("PRIVATE_SYNTHETIC_LABEL", repr(result))
        for entry, blob in zip(manifest["candidate"]["blobs"], result.snapshot.blobs, strict=True):
            self.assertEqual(entry["path"], "blobs/" + sha256(blob.content).hexdigest())
            self.assertEqual(entry["bytes"], len(blob.content))

        manifest["candidate"]["files"].clear()
        self.assertEqual(len(json.loads(result.manifest_json)["candidate"]["files"]), 3)
        with self.assertRaises(FrozenInstanceError):
            result.manifest_json = b"changed"
        with self.assertRaises(FrozenInstanceError):
            result.snapshot.blobs[0].content = b"changed"

    def test_stale_revision_and_digest_fail_independently_even_when_tree_is_equal(self):
        newer = original_snapshot(revision="fixture-revision-2")
        self.assertEqual(newer.tree_sha256, self.original.tree_sha256)
        self.refuses(preview.RemediationPreviewError, "stale_snapshot", snapshot=newer)
        self.refuses(candidate.RemediationCandidateError, "stale_revision", snapshot=newer,
                     expected_snapshot_sha256=newer.snapshot_sha256)
        unknown = original_snapshot(revision=None)
        self.refuses(candidate.RemediationCandidateError, "stale_revision", snapshot=unknown,
                     expected_snapshot_sha256=unknown.snapshot_sha256, expected_revision=None)

    def test_candidate_pin_prevents_changed_edits_after_preview(self):
        changed = (replace(self.edits[0], replacement=b"amber"), self.edits[1])
        self.refuses(candidate.RemediationCandidateError, "stale_preview", edits=changed)
        self.refuses(candidate.RemediationCandidateError, "stale_preview",
                     expected_candidate_snapshot_sha256=self.reviewed.candidate.tree_sha256)

    def test_equal_candidate_bytes_from_different_parents_keep_distinct_identities(self):
        other = original_snapshot(revision="fixture-revision-2")
        first = self.materialize()
        second = self.materialize(snapshot=other, expected_snapshot_sha256=other.snapshot_sha256,
                                  expected_revision="fixture-revision-2")
        self.assertEqual(first.snapshot, second.snapshot)
        self.assertNotEqual(first.manifest_sha256, second.manifest_sha256)

    def test_overlap_and_stale_member_are_refused_by_preview(self):
        overlap = replace(self.edits[0], start=self.edits[0].start + 1)
        self.refuses(preview.RemediationPreviewError, "ambiguous_ranges", edits=(self.edits[0], overlap))
        self.refuses(preview.RemediationPreviewError, "stale_member",
                     edits=(replace(self.edits[0], original_sha256="0" * 64),))

    def test_unsafe_or_unlisted_paths_and_forged_original_bytes_are_denied(self):
        for path in ("../preferences.txt", "/settings/preferences.txt", "settings\\preferences.txt",
                     "C:/settings/preferences.txt", "settings/preferences.txt:ads", PATH.upper(),
                     "settings/missing.txt"):
            with self.subTest(path=path):
                self.refuses(preview.RemediationPreviewError, "stale_member",
                             edits=(replace(self.edits[0], path=path),))
        blob = self.original.blobs[0]
        forged = replace(self.original, blobs=(replace(blob, content=b"x" * blob.bytes),) + self.original.blobs[1:])
        self.refuses(preview.RemediationPreviewError, "invalid_snapshot", snapshot=forged)

    def test_byte_and_manifest_bounds(self):
        oversized = replace(self.edits[0], replacement=b"x" * (preview.MAX_REPLACEMENT_BYTES + 1))
        self.refuses(preview.RemediationPreviewError, "size_limit", edits=(oversized,))
        exact = len(self.materialize().manifest_json)
        with patch.object(candidate, "MAX_MANIFEST_BYTES", exact):
            self.assertEqual(len(self.materialize().manifest_json), exact)
        with patch.object(candidate, "MAX_MANIFEST_BYTES", exact - 1):
            self.refuses(candidate.RemediationCandidateError, "manifest_limit")

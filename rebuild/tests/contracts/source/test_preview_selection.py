"""Resolve an approved synthetic member and feed it through the real preview."""
from pathlib import Path
import unittest
from unittest.mock import patch
from uuid import UUID

from pydantic import ValidationError

from packages.contracts.evidence.models import Provenance
from packages.contracts.source import snapshot as source
from services.api.errors import Problem
from services.api.source import preview_selection as selection
from services.api.source.authorized_preview import resolve_preview
from test_authorized_preview import (
    ARTIFACT, ASSOCIATION, AUTHENTICATED, CASE, DIGEST, MEMBER, ORIGINAL, SOURCE, EvidenceFixture, raw_export,
)


class PreviewSelectionTests(unittest.TestCase):
    def setUp(self):
        self.evidence = EvidenceFixture()
        self.calls = []
        provenance = Provenance(source_system="fixture", source_entity="source_tree", source_id="tree-A",
                                migration_version="v1", source_revision="original-revision")
        self.request = source.SourceTreeRequest(provenance, tuple(
            source.SourceFileInput(path, ORIGINAL, DIGEST, len(ORIGINAL)) for path in (MEMBER, "src/copy.txt")
        ))
        self.snapshot = source.build_source_snapshot(self.request)
        self.member = next(member for member in self.snapshot.files if member.path == MEMBER)
        self.binding = selection.SourceMemberBinding(
            case_id=CASE, association_id=ASSOCIATION, association_revision=7, artifact_id=ARTIFACT,
            source_id=SOURCE, snapshot_sha256=self.snapshot.snapshot_sha256, member_id=self.member.id,
            member_path=MEMBER, member_sha256=DIGEST, member_bytes=len(ORIGINAL),
        )
        self.resolver = selection.PreviewSelectionResolver(self.evidence, self.load_binding, self.load_snapshot)

    def load_binding(self, case_id, association_id, revision):
        self.calls.append(("binding", case_id, association_id, revision))
        self.assertEqual(self.evidence.open_checkouts, 0)
        return self.binding

    def load_snapshot(self, digest):
        self.calls.append(("snapshot", digest))
        self.assertEqual(self.evidence.open_checkouts, 0)
        return self.snapshot

    def resolve(self):
        return self.resolver(AUTHENTICATED, CASE, ASSOCIATION)

    def test_live_grant_and_exact_server_mapping_produce_usable_selection(self):
        approved = self.resolve()
        self.assertEqual(self.calls, [("binding", CASE, ASSOCIATION, 7), ("snapshot", self.snapshot.snapshot_sha256)])
        self.assertEqual([event for event, _ in self.evidence.events], ["authorize", "authorize"])
        self.assertEqual((approved.case_revision, approved.association_revision), (3, 7))
        self.assertEqual((approved.member_path, approved.member_sha256), (MEMBER, DIGEST))
        with patch.object(Path, "is_symlink", return_value=False), patch.object(Path, "is_file", return_value=True), \
             patch.object(Path, "open", autospec=True, side_effect=self.evidence.read):
            metadata = resolve_preview(raw_export(), principal=AUTHENTICATED, selection=approved,
                                       engine=self.evidence, evidence_root=Path.cwd() / "synthetic-root")
        self.assertEqual(metadata["changed_members"][0]["path"], MEMBER)
        self.assertEqual(approved.snapshot.content_for(MEMBER), ORIGINAL)
        self.evidence.row["case_revision"] = 4
        self.assertEqual(self.resolve().case_revision, 4)

    def test_grant_before_catalog_and_fresh_after_read(self):
        self.evidence.denied_at = {1}
        self.assertIsNone(self.resolve())
        self.assertEqual(self.calls, [])
        self.evidence.denied_at = {3}
        self.assertIsNone(self.resolve())
        self.assertEqual(len(self.calls), 2)
        self.assertEqual(self.evidence.open_checkouts, 0)

    def test_cross_case_relinked_artifact_and_stale_association_refuse_before_snapshot(self):
        original = self.binding
        for changed in ({"case_id": UUID(int=99)}, {"artifact_id": UUID(int=99)}, {"source_id": UUID(int=99)},
                        {"association_revision": 4}, {"association_id": UUID(int=99)}, {"member_bytes": 1}):
            with self.subTest(changed=changed):
                self.calls.clear()
                self.binding = original.model_copy(update=changed)
                self.assertIsNone(self.resolve())
                self.assertEqual(self.calls, [("binding", CASE, ASSOCIATION, 7)])

    def test_identical_bytes_at_another_path_and_snapshot_digest_mismatch_refuse(self):
        original = self.binding
        self.binding = original.model_copy(update={"member_path": "src/copy.txt"})
        self.assertIsNone(self.resolve())
        self.binding = original.model_copy(update={"snapshot_sha256": "a" * 64})
        self.assertIsNone(self.resolve())
        self.binding = None
        self.calls.clear()
        self.assertIsNone(self.resolve())
        self.assertEqual(self.calls, [("binding", CASE, ASSOCIATION, 7)])

    def test_closed_binding_version_and_sanitized_loader_failure(self):
        for invalid in ({"schema_version": True}, {"schema_version": 2}, {"external_path": "unexpected"}):
            with self.assertRaises(ValidationError):
                selection.SourceMemberBinding.model_validate(self.binding.model_dump() | invalid)
        self.assertEqual(selection.SourceMemberBinding.model_validate_json(self.binding.model_dump_json()), self.binding)
        with patch.object(selection.preview, "_admit", side_effect=ValueError("PRIVATE_FIXTURE")):
            with self.assertRaises(Problem) as raised:
                self.resolve()
        self.assertEqual(raised.exception.code, "source_selection_unavailable")
        self.assertNotIn("PRIVATE_FIXTURE", raised.exception.message)

    def test_catalog_models_are_strictly_readmitted_before_snapshot_load(self):
        class StringSubclass(str):
            pass

        original = self.binding
        for invalid in ({"schema_version": True}, {"association_revision": 7.0},
                        {"member_bytes": float(len(ORIGINAL))}, {"member_bytes": True},
                        {"case_id": str(CASE)}, {"artifact_id": UUID(int=0)},
                        {"member_path": StringSubclass(MEMBER)}, {"member_sha256": DIGEST.encode()},
                        {"member_sha256": "a" * 65}, {"snapshot_sha256": "A" * 64},
                        {"extra": "unexpected"}):
            with self.subTest(invalid=invalid):
                self.binding = original.model_copy(update=invalid)
                self.calls.clear()
                with self.assertRaises(Problem) as raised:
                    self.resolve()
                self.assertEqual(raised.exception.code, "source_selection_unavailable")
                self.assertEqual(self.calls, [("binding", CASE, ASSOCIATION, 7)])

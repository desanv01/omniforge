"""Use an isolated synthetic catalog root and the shipped bundle verifier."""
from base64 import b64encode
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import UUID

from infra.source import verify_bundle
from packages.contracts.evidence.models import Provenance
from packages.contracts.source import snapshot as source
from services.api.source import preview_catalog as catalog
from services.api.source.preview_selection import PreviewSelectionResolver, SourceMemberBinding
from test_authorized_preview import ARTIFACT, ASSOCIATION, AUTHENTICATED, CASE, DIGEST, MEMBER, ORIGINAL, SOURCE, EvidenceFixture


class PreviewCatalogTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory(prefix="source-preview-catalog-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.reader = catalog.PreviewCatalog(self.root)
        provenance = Provenance(source_system="synthetic", source_entity="source_tree", source_id="catalog-fixture",
                                migration_version="v1")
        self.request = source.SourceTreeRequest(provenance, tuple(
            source.SourceFileInput(path, ORIGINAL, DIGEST, len(ORIGINAL)) for path in (MEMBER, "src/copy.txt")
        ))
        self.snapshot = source.build_source_snapshot(self.request)
        self.bundle = self.portable(self.snapshot)
        member = next(item for item in self.snapshot.files if item.path == MEMBER)
        self.binding = SourceMemberBinding(case_id=CASE, association_id=ASSOCIATION, association_revision=7,
            artifact_id=ARTIFACT, source_id=SOURCE, snapshot_sha256=self.snapshot.snapshot_sha256,
            member_id=member.id, member_path=MEMBER, member_sha256=DIGEST, member_bytes=len(ORIGINAL))
        self.confirmed = []
        self.publisher = catalog.PreviewCatalogPublisher(self.reader, confirm_committed_member=self.confirm)

    def confirm(self, binding):
        self.confirmed.append(binding)
        return True

    def portable(self, snapshot):
        return json.dumps({"schema_version": 1, "kind": "source_capture_bundle", "profile": verify_bundle.PROFILE,
                           "snapshot": snapshot.metadata(), "content": [
                               {"sha256": blob.sha256, "bytes": blob.bytes,
                                "base64": b64encode(blob.content).decode("ascii")} for blob in snapshot.blobs
                           ]}, indent=2).encode("utf-8")

    def test_publish_replay_and_reopened_loaders_feed_existing_resolver(self):
        self.assertEqual(self.publisher.publish(self.binding, self.bundle), self.binding)
        initial = {path.name: path.stat().st_ino for path in self.root.iterdir()}
        compact = json.dumps(json.loads(self.bundle), separators=(",", ":")).encode("utf-8")
        self.assertEqual(self.publisher.publish(self.binding, compact), self.binding)
        self.assertEqual({path.name: path.stat().st_ino for path in self.root.iterdir()}, initial)
        self.assertEqual(self.confirmed, [self.binding, self.binding])
        reopened = catalog.PreviewCatalog(self.root)
        self.assertEqual(reopened.load_binding(CASE, ASSOCIATION, 7), self.binding)
        self.assertIsNone(reopened.load_binding(CASE, ASSOCIATION, 8))
        self.assertIsNone(reopened.load_binding(UUID(int=99), ASSOCIATION, 7))
        self.assertEqual(reopened.load_snapshot(self.snapshot.snapshot_sha256), self.snapshot)
        use = PreviewSelectionResolver(EvidenceFixture(), reopened.load_binding, reopened.load_snapshot)
        self.assertEqual(use(AUTHENTICATED, CASE, ASSOCIATION).snapshot, self.snapshot)

    def test_denied_or_malformed_member_writes_nothing(self):
        deny = catalog.PreviewCatalogPublisher(self.reader, confirm_committed_member=lambda _: False)
        with self.assertRaisesRegex(catalog.CatalogError, "^catalog_publication_denied$"):
            deny.publish(self.binding, self.bundle)
        alternate_path = self.binding.model_copy(update={"member_path": "src/copy.txt"})
        with self.assertRaisesRegex(catalog.CatalogError, "^invalid_catalog_publication$"):
            self.publisher.publish(alternate_path, self.bundle)
        with self.assertRaisesRegex(catalog.CatalogError, "^invalid_catalog_publication$"):
            self.publisher.publish(self.binding, b"{}")
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual(self.confirmed, [])

    def test_conflicting_commit_is_refused_and_existing_record_remains(self):
        self.publisher.publish(self.binding, self.bundle)
        alternate = self.binding.model_copy(update={"source_id": UUID(int=99)})
        with self.assertRaisesRegex(catalog.CatalogError, "^catalog_binding_conflict$"):
            self.publisher.publish(alternate, self.bundle)
        self.assertEqual(self.reader.load_binding(CASE, ASSOCIATION, 7), self.binding)

    def test_failed_commit_never_exposes_binding_and_replay_finishes(self):
        original_publish = self.publisher._publish_file

        def stop_at_binding(name, raw):
            if name.startswith("binding-"):
                raise OSError("PRIVATE_PATH")
            return original_publish(name, raw)

        with patch.object(self.publisher, "_publish_file", side_effect=stop_at_binding):
            with self.assertRaisesRegex(catalog.CatalogError, "^catalog_publication_failed$"):
                self.publisher.publish(self.binding, self.bundle)
        self.assertIsNone(self.reader.load_binding(CASE, ASSOCIATION, 7))
        self.assertEqual(self.reader.load_snapshot(self.snapshot.snapshot_sha256), self.snapshot)
        self.publisher.publish(self.binding, self.bundle)
        self.assertEqual(self.reader.load_binding(CASE, ASSOCIATION, 7), self.binding)
        next(path for path in self.root.iterdir() if path.name.startswith("snapshot-")).unlink()
        with self.assertRaisesRegex(catalog.CatalogError, "^invalid_catalog_binding$"):
            self.reader.load_binding(CASE, ASSOCIATION, 7)

    def test_inventory_limit_keeps_idempotent_replay_available(self):
        with patch.object(catalog, "MAX_RECORDS", 2 + catalog.TRANSIENT_ENTRIES):
            self.publisher.publish(self.binding, self.bundle)
            self.publisher.publish(self.binding, self.bundle)
            with self.assertRaisesRegex(catalog.CatalogError, "^catalog_limit$"):
                self.publisher.publish(self.binding.model_copy(update={"association_revision": 8}), self.bundle)
        self.assertIsNone(self.reader.load_binding(CASE, ASSOCIATION, 8))
        self.assertEqual(len(list(self.root.iterdir())), 2)

    def test_confirmation_receives_detached_record_and_mutation_cannot_commit(self):
        def mutate(confirmation):
            self.assertIsNot(confirmation, self.binding)
            self.assertIsNot(confirmation.case_id, self.binding.case_id)
            object.__setattr__(confirmation.case_id, "int", 99)
            object.__setattr__(confirmation, "association_revision", 8)
            object.__setattr__(confirmation, "snapshot_sha256", "a" * 64)
            return True

        publisher = catalog.PreviewCatalogPublisher(self.reader, confirm_committed_member=mutate)
        with self.assertRaisesRegex(catalog.CatalogError, "^catalog_publication_denied$"):
            publisher.publish(self.binding, self.bundle)
        self.assertEqual(self.binding.case_id, CASE)
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual(self.publisher.publish(self.binding, self.bundle), self.binding)
        self.assertIsNone(self.reader.load_binding(UUID(int=99), ASSOCIATION, 8))

    def test_posix_extra_entry_is_reserved_at_cap_and_counted_after_interruption(self):
        for index in range(catalog.MAX_RECORDS - 2):
            (self.root / f"pending-fixture-{index}").touch()
        original_publish = self.publisher._publish_file

        def leave_staging_after_link(name, raw):
            original_publish(name, raw)
            if name.startswith("binding-"):
                (self.root / "pending-interrupted").write_bytes(raw)
                raise OSError("simulated interruption after link")

        with patch.object(catalog, "TRANSIENT_ENTRIES", 1):
            with self.assertRaisesRegex(catalog.CatalogError, "^catalog_limit$"):
                self.publisher.publish(self.binding, self.bundle)
            self.assertFalse(list(self.root.glob("snapshot-*")))
            (self.root / "pending-fixture-0").unlink()
            with patch.object(self.publisher, "_publish_file", side_effect=leave_staging_after_link):
                with self.assertRaisesRegex(catalog.CatalogError, "^catalog_publication_failed$"):
                    self.publisher.publish(self.binding, self.bundle)
            self.assertEqual(len(list(self.root.iterdir())), catalog.MAX_RECORDS)
            self.assertEqual(self.publisher.publish(self.binding, self.bundle), self.binding)
            with self.assertRaisesRegex(catalog.CatalogError, "^catalog_limit$"):
                self.publisher.publish(self.binding.model_copy(update={"association_revision": 8}), self.bundle)

    def test_bad_lookup_keys_and_corrupt_catalog_records_are_refused(self):
        with self.assertRaisesRegex(catalog.CatalogError, "^invalid_snapshot_key$"):
            self.reader.load_snapshot("../outside")
        with self.assertRaisesRegex(catalog.CatalogError, "^invalid_selection_key$"):
            self.reader.load_binding(CASE, ASSOCIATION, True)
        self.publisher.publish(self.binding, self.bundle)
        record = next(self.root.glob("binding-*.json"))
        record.write_bytes(record.read_bytes().replace(b'"schema_version":1', b'"schema_version":1,"schema_version":1'))
        with self.assertRaisesRegex(catalog.CatalogError, "^invalid_catalog_binding$"):
            self.reader.load_binding(CASE, ASSOCIATION, 7)
        wrong_snapshot = source.build_source_snapshot(replace(self.request, captured_at_original="2026-12-08T00:00:00Z"))
        next(self.root.glob("snapshot-*.json")).write_bytes(self.portable(wrong_snapshot))
        with self.assertRaisesRegex(catalog.CatalogError, "^invalid_catalog_snapshot$"):
            self.reader.load_snapshot(self.snapshot.snapshot_sha256)

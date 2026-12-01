"""Supplied synthetic exports and archive observations; no acquisition or persistence."""
from dataclasses import FrozenInstanceError, fields, replace
import hashlib
import json
import traceback
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from packages.contracts.migration import legacy_case, legacy_case_archive as archive, reconcile


ARTIFACT_ID = UUID("70c93934-edc1-4cd8-a928-f8cb74535ca0")


def export(**changes):
    value = {"id": "42", "title": "PRIVATE_SYNTHETIC_TITLE", "question": "PRIVATE_SYNTHETIC_BODY",
             "created_at": "2026-10-23T09:10:11+08:00", "finding_id": "9",
             "scope": {"private": "PRIVATE_SYNTHETIC_STATE"}}
    value.update(changes)
    return json.dumps(value, ensure_ascii=False).encode("utf-8")


def arguments(raw=None):
    raw = export() if raw is None else raw
    projection = legacy_case.project_legacy_case(raw, source_system="synthetic-installation",
                                                source_id="42", created_at="2026-10-23T01:10:11Z")
    record = reconcile.MigrationRecord(
        projection.source, "archived", reconcile.TargetReference("omniforge", "artifacts", ARTIFACT_ID),
        projection.original_sha256)
    return dict(original_bytes=raw, source_system="synthetic-installation", source_id="42",
                created_at="2026-10-23T01:10:11Z", archived_bytes=raw,
                mapping_version=projection.mapping_version, candidate_case_id=projection.candidate.id,
                archive_record=record)


class LegacyCaseArchiveTests(unittest.TestCase):
    def refuses(self, code, supplied):
        with self.assertRaises(archive.LegacyCaseArchiveError) as caught:
            archive.observe_legacy_case_archive(**supplied)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), archive.MESSAGES[code])
        self.assertNotIn("PRIVATE_SYNTHETIC", "".join(traceback.format_exception(caught.exception)))
        self.assertTrue(caught.exception.__suppress_context__)

    def test_exact_agreement_metadata_only_immutable_and_deterministic(self):
        supplied = arguments()
        with patch("builtins.open", side_effect=AssertionError("No supplied path opens")):
            result = archive.observe_legacy_case_archive(**supplied)
        self.assertEqual(result, archive.observe_legacy_case_archive(**supplied))
        self.assertEqual(result.archive_bytes, len(supplied["original_bytes"]))
        self.assertEqual(result.archive_sha256, hashlib.sha256(supplied["original_bytes"]).hexdigest())
        self.assertEqual(result.archive_record, supplied["archive_record"])
        self.assertEqual(result.candidate_case_id, supplied["candidate_case_id"])
        metadata = result.metadata()
        for key in ("durable_publication", "grants", "provenance_authenticity", "converted_state", "cutover"):
            self.assertEqual(metadata[key], "unverified")
        self.assertFalse(metadata["complete"])
        encoded = json.dumps(metadata, sort_keys=True).encode()
        self.assertNotIn(b"PRIVATE_SYNTHETIC", encoded)
        self.assertLess(len(encoded), 4096)
        self.assertFalse(any(isinstance(getattr(result, field.name), bytes) for field in fields(result)))
        with self.assertRaises(FrozenInstanceError):
            result.archive_bytes = 0
        with self.assertRaises(FrozenInstanceError):
            result.archive_record.disposition = "converted"
        metadata["source"]["source_id"] = "other"
        metadata["archive_record"]["target"]["target_id"] = "other"
        self.assertEqual(result.metadata()["source"]["source_id"], "42")
        self.assertEqual(result.archive_record.target.target_id, ARTIFACT_ID)

    def test_observation_record_can_be_reconciled_without_conversion(self):
        supplied = arguments()
        result = archive.observe_legacy_case_archive(**supplied)
        expected = reconcile.MigrationLedger("synthetic-archive", result.mapping_version,
                                              (supplied["archive_record"],))
        observed = replace(expected, records=(result.archive_record,))
        delta = reconcile.reconcile_ledgers(expected, observed)
        self.assertTrue(delta.matches)
        self.assertEqual(delta.observed_counts.archived, 1)
        self.assertEqual(delta.observed_counts.converted, 0)

    def test_changed_or_reformatted_bytes_refused_even_for_same_candidate(self):
        supplied = arguments()
        reformatted = json.dumps(json.loads(export()), sort_keys=True, indent=2).encode()
        for raw in (b"", b"\xff", export(title="Changed"), reformatted, export() + b" ",
                    bytearray(export()), memoryview(export()), b"x" * (legacy_case.MAX_EXPORT_BYTES + 1)):
            with self.subTest(kind=type(raw).__name__, size=len(raw)):
                self.refuses("invalid_archive", dict(supplied, archived_bytes=raw))
        other = arguments(reformatted)
        self.assertEqual(other["candidate_case_id"], supplied["candidate_case_id"])
        result = archive.observe_legacy_case_archive(**other)
        self.assertNotEqual(result.archive_sha256, hashlib.sha256(export()).hexdigest())

    def test_source_refusals_use_fixed_diagnostics(self):
        supplied = arguments()
        for raw in (b"", b"\xff", b"{}", b'{"id":"42","id":"42"}',
                    export(id="43"), export(title=False), export(created_at="bad"),
                    bytearray(export()), b"x" * (legacy_case.MAX_EXPORT_BYTES + 1)):
            self.refuses("invalid_source", dict(supplied, original_bytes=raw))
        for changes in ({"source_system": "PRIVATE_SYNTHETIC/path"}, {"source_id": "042"},
                        {"source_id": "43"}, {"created_at": "2026-10-23T01:10:12Z"}):
            self.refuses("invalid_source", dict(supplied, **changes))

    def test_foreign_mapping_candidate_source_and_digest_refused(self):
        supplied = arguments()
        record = supplied["archive_record"]
        for version in ("foreign-v1", True, None):
            self.refuses("invalid_association", dict(supplied, mapping_version=version))
        for candidate in (uuid4(), str(supplied["candidate_case_id"]), UUID(int=0), None):
            self.refuses("invalid_association", dict(supplied, candidate_case_id=candidate))
        records = [replace(record, source=replace(record.source, source_system="foreign")),
                   replace(record, source=replace(record.source, source_entity="other")),
                   replace(record, source=replace(record.source, source_id="43")),
                   replace(record, payload_sha256="0" * 64), replace(record, payload_sha256="A" * 64),
                   replace(record, disposition="converted"), replace(record, reason_code="extra"),
                   replace(record, target=replace(record.target, target_system="foreign")),
                   replace(record, target=replace(record.target, target_entity="cases")),
                   reconcile.MigrationRecord(record.source, "unsupported", reason_code="unmapped"),
                   replace(record, source={"source_id": "42"}), None]
        for index, changed in enumerate(records):
            with self.subTest(index=index):
                self.refuses("invalid_association", dict(supplied, archive_record=changed))

    def test_malformed_uuid_objects_are_refused_and_auxiliary_metadata_normalized(self):
        supplied = arguments()
        for bits in (None, True, "PRIVATE_SYNTHETIC", -1, 0, 1 << 128):
            malformed = object.__new__(UUID)
            if bits is not None:
                object.__setattr__(malformed, "int", bits)
            self.refuses("invalid_association", dict(supplied, candidate_case_id=malformed))
            record = supplied["archive_record"]
            changed = replace(record, target=replace(record.target, target_id=malformed))
            self.refuses("invalid_association", dict(supplied, archive_record=changed))
        for field in ("candidate", "artifact"):
            original = supplied["candidate_case_id"] if field == "candidate" else ARTIFACT_ID
            unusual = object.__new__(UUID)
            object.__setattr__(unusual, "int", original.int)
            object.__setattr__(unusual, "is_safe", {"PRIVATE_SYNTHETIC": []})
            changed = dict(supplied)
            if field == "candidate":
                changed["candidate_case_id"] = unusual
            else:
                record = supplied["archive_record"]
                changed["archive_record"] = replace(record, target=replace(record.target, target_id=unusual))
            result = archive.observe_legacy_case_archive(**changed)
            self.assertEqual(result, archive.observe_legacy_case_archive(**supplied))
            self.assertNotIn("PRIVATE_SYNTHETIC", json.dumps(result.metadata()))
            self.assertIsNot(result.candidate_case_id, unusual)
            self.assertIsNot(result.archive_record.target.target_id, unusual)

    def test_same_bytes_foreign_installation_changes_candidate_and_source_binding(self):
        supplied = arguments()
        other = dict(supplied, source_system="other-installation")
        self.refuses("invalid_association", other)
        projection = legacy_case.project_legacy_case(export(), source_system="other-installation",
                                                    source_id="42", created_at=supplied["created_at"])
        other["candidate_case_id"] = projection.candidate.id
        self.refuses("invalid_association", other)
        other["archive_record"] = replace(supplied["archive_record"], source=projection.source)
        result = archive.observe_legacy_case_archive(**other)
        self.assertEqual(result.archive_sha256, supplied["archive_record"].payload_sha256)
        self.assertNotEqual(result.candidate_case_id, supplied["candidate_case_id"])


if __name__ == "__main__":
    unittest.main()

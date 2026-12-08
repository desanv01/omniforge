"""Pass editor-format supplied bytes through the real source preview gate."""
from base64 import b64encode
from codecs import BOM_UTF8
from dataclasses import replace
from datetime import datetime, timezone
from hashlib import sha256
import json
import unittest
from unittest.mock import patch
from uuid import UUID

from packages.contracts.evidence.models import Provenance
from packages.contracts.source import remediation_preview as preview, snapshot as source
from services.api.contracts import ArtifactAssociation
from services.api.source import remediation_proposal as proposal


CASE_ID, ASSOCIATION_ID, ARTIFACT_ID, SOURCE_ID = (UUID(int=n) for n in range(1, 5))
PATH = "src/preferences.txt"
ORIGINAL = BOM_UTF8 + b"theme = light\r\nlabel = sample\r\n"
REPLACEMENT = BOM_UTF8 + "theme = dark\r\nlabel = café\r\n".encode("utf-8")


def digest(body):
    return sha256(body).hexdigest()


def binding_for(original):
    association = ArtifactAssociation(
        id=ASSOCIATION_ID, case_id=CASE_ID, artifact_id=ARTIFACT_ID, source_id=SOURCE_ID,
        sha256=digest(original), bytes=len(original), media_type="text/plain",
        original_name="preferences.txt", imported_at=datetime(2026, 12, 8, tzinfo=timezone.utc),
        publication_status="committed", revision=7,
    )
    provenance = Provenance(source_system="fixture", source_entity="source_tree", source_id=str(SOURCE_ID),
                            migration_version="fixture-v1", source_revision="source-v3")
    snapshot = source.build_source_snapshot(source.SourceTreeRequest(provenance, tuple(
        source.SourceFileInput(path, body, digest(body), len(body))
        for path, body in ((PATH, original), ("src/copy.txt", original), ("data/sample.bin", b"\x00\xff"))
    )))
    return proposal.VerifiedSourceBinding(CASE_ID, 3, association, snapshot, snapshot.snapshot_sha256, PATH)


def editor_export(original=ORIGINAL, replacement=REPLACEMENT, *, newline="CRLF", bom=True):
    return {
        "schema_version": 1, "kind": "unapplied_source_edit_proposal", "source_snapshot_sha256": None,
        "required_validation": "build_source_snapshot_then_preview_remediation",
        "base": {"case_id": str(CASE_ID), "case_revision": 3, "association_id": str(ASSOCIATION_ID),
                 "association_revision": 7, "artifact_id": str(ARTIFACT_ID), "source_id": str(SOURCE_ID),
                 "original_sha256": digest(original), "original_bytes": len(original)},
        "edits": [{"path": PATH, "original_sha256": digest(original), "start": 0, "end": len(original),
                   "replacement_base64": b64encode(replacement).decode("ascii")}],
        "candidate": {"sha256": digest(replacement), "bytes": len(replacement), "encoding": "utf-8",
                      "newline": newline, "bom": bom},
        "application": "not_performed", "execution": "not_performed", "snapshot_validation": "not_performed",
    }


def raw_export(wire):
    return (json.dumps(wire, indent=2) + "\n").encode("utf-8")


class ProposalAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.binding = binding_for(ORIGINAL)

    def refuses(self, code, wire, binding=None):
        with self.assertRaises(proposal.ProposalError) as caught:
            proposal.admit_proposal(wire if isinstance(wire, bytes) else raw_export(wire),
                                    binding=self.binding if binding is None else binding)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), proposal.MESSAGES[code])

    def test_editor_wire_admits_exact_snapshot_preview_and_preserves_original(self):
        original = self.binding.snapshot
        before = original.metadata()
        expected = preview.preview_remediation(original, expected_snapshot_sha256=self.binding.snapshot_sha256,
                                               edits=(preview.ByteEdit(PATH, digest(ORIGINAL), 0,
                                                                       len(ORIGINAL), REPLACEMENT),))
        raw = raw_export(editor_export())
        with patch("builtins.open", side_effect=AssertionError("filesystem")), \
             patch("os.open", side_effect=AssertionError("filesystem")), \
             patch("socket.socket", side_effect=AssertionError("network")), \
             patch("subprocess.Popen", side_effect=AssertionError("execution")):
            result = proposal.admit_proposal(raw, binding=self.binding)
        self.assertEqual(result, expected)
        self.assertEqual(result.candidate.content_for(PATH), REPLACEMENT)
        self.assertEqual(result.candidate.content_for("src/copy.txt"), ORIGINAL)
        self.assertEqual(result.candidate.content_for("data/sample.bin"), b"\x00\xff")
        self.assertEqual(original.content_for(PATH), ORIGINAL)
        self.assertEqual(original.metadata(), before)
        self.assertEqual(result.metadata()["application"], "not_performed")
        self.assertEqual(result.metadata()["execution"], "not_performed")

    def test_supported_lf_empty_and_crlf_source_can_export_single_line(self):
        for original, replacement, newline, bom in (
            (b"old\n", b"new\n", "LF", False), (b"", b"new\n", "LF", False),
            (ORIGINAL, BOM_UTF8 + b"new", "CRLF", True), (b"old\n", b"", "LF", False),
        ):
            with self.subTest(original=original, replacement=replacement):
                raw = raw_export(editor_export(original, replacement, newline=newline, bom=bom))
                result = proposal.admit_proposal(raw, binding=binding_for(original))
                self.assertEqual(result.candidate.content_for(PATH), replacement)

    def test_stale_foreign_and_alternate_member_selection_are_denied(self):
        for key, value in (("case_id", str(UUID(int=5))), ("case_revision", 2), ("association_revision", 8),
                           ("association_id", str(UUID(int=5))), ("artifact_id", str(UUID(int=5))),
                           ("source_id", str(UUID(int=5))), ("original_sha256", "0" * 64),
                           ("original_bytes", len(ORIGINAL) - 1)):
            with self.subTest(field=key):
                wire = editor_export()
                wire["base"][key] = value
                self.refuses("stale_proposal", wire)
        for path in ("src/copy.txt", "../outside.txt", "SRC/preferences.txt"):
            with self.subTest(path=path):
                wire = editor_export()
                wire["edits"][0]["path"] = path
                self.refuses("stale_proposal", wire)

    def test_independent_binding_must_match_committed_complete_original(self):
        for binding in (replace(self.binding, snapshot_sha256="0" * 64),
                        replace(self.binding, association=self.binding.association.model_copy(
                            update={"publication_status": "pending"})),
                        replace(self.binding, association=self.binding.association.model_copy(
                            update={"case_id": UUID(int=5)})),
                        replace(self.binding, snapshot=binding_for(b"other").snapshot)):
            self.refuses("invalid_binding", editor_export(), binding)
        partial_length = self.binding.association.model_copy(update={"bytes": len(ORIGINAL) - 1})
        wire = editor_export()
        wire["base"]["original_bytes"] -= 1
        wire["edits"][0]["end"] -= 1
        with patch.object(preview, "preview_remediation", wraps=preview.preview_remediation) as project:
            self.refuses("invalid_binding", wire, replace(self.binding, association=partial_length))
            project.assert_not_called()

    def test_closed_unapplied_envelope_and_canonical_base64(self):
        for field, changed in (("schema_version", True), ("source_snapshot_sha256", "a" * 64),
                               ("execution", "performed"), ("extra", "forbidden"), ("edits", [])):
            with self.subTest(field=field):
                self.refuses("invalid_proposal", editor_export() | {field: changed})
        wire = editor_export()
        wire["edits"][0]["start"] = False
        self.refuses("invalid_proposal", wire)
        self.refuses("invalid_proposal", raw_export(editor_export()).replace(
            b'"schema_version": 1,', b'"schema_version": 1, "schema_version": 1,', 1))
        self.refuses("invalid_proposal", b" " * (proposal.MAX_PROPOSAL_BYTES + 1))
        wire = editor_export(b"old", b"f", newline="LF", bom=False)
        wire["edits"][0]["replacement_base64"] = "Zh=="
        self.refuses("invalid_candidate", wire, binding_for(b"old"))
        wire = editor_export()
        wire["candidate"]["sha256"] = "a" * 64
        self.refuses("invalid_candidate", wire)
        self.refuses("invalid_candidate", editor_export(replacement=ORIGINAL))

    def test_text_format_has_to_match_actual_original_and_candidate(self):
        with patch.object(preview, "preview_remediation", wraps=preview.preview_remediation) as project:
            for changed in (b"no bom\r\n", BOM_UTF8 + b"LF\n", BOM_UTF8 + b"mixed\r\nLF\n",
                            BOM_UTF8 + b"bare\r", BOM_UTF8 + b"\xff", BOM_UTF8 + b"nul\x00",
                            BOM_UTF8 + b"\r\n" * proposal.MAX_LINES):
                with self.subTest(changed=changed[:18]):
                    self.refuses("unsupported_text", editor_export(replacement=changed))
            for original in (b"\xff", b"mixed\r\nand\n"):
                self.refuses("unsupported_text", editor_export(original=original), binding_for(original))
            self.refuses("unsupported_text", editor_export(newline="LF"))
            self.refuses("invalid_candidate", editor_export(replacement=b"x" * (proposal.MAX_TEXT_BYTES + 1)))
            project.assert_not_called()

"""Exercise the real resolver, scoped range reader and proposal preview together."""
from base64 import b64encode
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from uuid import UUID

from packages.contracts.evidence.models import Provenance
from packages.contracts.source import snapshot as source
from services.api.errors import Problem
from services.api.source import authorized_preview as resolver
from services.api.streams import PrincipalContext


PRINCIPAL, CASE, ASSOCIATION, ARTIFACT, SOURCE = (UUID(int=n) for n in range(1, 6))
AUTHENTICATED = PrincipalContext(PRINCIPAL, "a" * 64)
MEMBER = "src/theme.txt"
ORIGINAL = b"\xef\xbb\xbftheme = light\r\n"
REPLACEMENT = b"\xef\xbb\xbftheme = dark\r\n"
DIGEST = sha256(ORIGINAL).hexdigest()


class EvidenceFixture:
    def __init__(self):
        self.events = []
        self.open_checkouts = 0
        self.denied_at = set()
        self.bump_at = set()
        self.observations = 0
        self.stored = ORIGINAL
        self.row = dict(id=ASSOCIATION, case_id=CASE, artifact_id=ARTIFACT, source_id=SOURCE,
                        original_name="theme.txt", media_type="text/plain", sha256=DIGEST, bytes=len(ORIGINAL),
                        publication_status="committed", revision=7, case_revision=3,
                        imported_at=datetime(2026, 12, 8, tzinfo=timezone.utc))

    @contextmanager
    def connect(self):
        self.open_checkouts += 1
        try:
            yield self
        finally:
            self.open_checkouts -= 1

    def execute(self, statement, parameters):
        if "p.token_hash" in str(statement):
            self.observations += 1
            self.events.append(("authorize", parameters))
            row = self.row | {"revision": 8} if self.observations in self.bump_at else self.row.copy()
            if self.observations in self.denied_at:
                row = None
        else:
            self.events.append(("range", parameters))
            row = {key: self.row[key] for key in ("sha256", "bytes", "publication_status")}

        class Result:
            def mappings(self):
                return self

            def one_or_none(self):
                return row

            def close(self):
                pass

        return Result()

    def read(self, path, mode):
        if self.open_checkouts or mode != "rb":
            raise AssertionError("Unexpected read scope")
        self.events.append(("blob", path))
        return BytesIO(self.stored)


def raw_export():
    return json.dumps({
        "schema_version": 1, "kind": "unapplied_source_edit_proposal", "source_snapshot_sha256": None,
        "required_validation": "build_source_snapshot_then_preview_remediation",
        "base": {"case_id": str(CASE), "case_revision": 3, "association_id": str(ASSOCIATION),
                 "association_revision": 7, "artifact_id": str(ARTIFACT), "source_id": str(SOURCE),
                 "original_sha256": DIGEST, "original_bytes": len(ORIGINAL)},
        "edits": [{"path": MEMBER, "original_sha256": DIGEST, "start": 0, "end": len(ORIGINAL),
                   "replacement_base64": b64encode(REPLACEMENT).decode("ascii")}],
        "candidate": {"sha256": sha256(REPLACEMENT).hexdigest(), "bytes": len(REPLACEMENT),
                      "encoding": "utf-8", "newline": "CRLF", "bom": True},
        "application": "not_performed", "execution": "not_performed", "snapshot_validation": "not_performed",
    }).encode("utf-8")


class AuthorizedPreviewTests(unittest.TestCase):
    def setUp(self):
        provenance = Provenance(source_system="fixture", source_entity="source_tree", source_id=str(SOURCE),
                                migration_version="fixture-v1", source_revision="source-v1")
        snapshot = source.build_source_snapshot(source.SourceTreeRequest(
            provenance, (source.SourceFileInput(MEMBER, ORIGINAL, DIGEST, len(ORIGINAL)),),
        ))
        self.selection = resolver.SourcePreviewSelection(CASE, 3, ASSOCIATION, 7, DIGEST, MEMBER,
                                                         snapshot.snapshot_sha256, snapshot)
        self.root = Path.cwd() / "synthetic-evidence-root"

    def run_preview(self, fixture, selection=None):
        with patch.object(Path, "is_symlink", return_value=False), patch.object(Path, "is_file", return_value=True), \
             patch.object(Path, "open", autospec=True, side_effect=fixture.read), \
             patch("socket.socket", side_effect=AssertionError("network")), \
             patch("subprocess.Popen", side_effect=AssertionError("execution")):
            return resolver.resolve_preview(raw_export(), principal=AUTHENTICATED,
                selection=self.selection if selection is None else selection, engine=fixture, evidence_root=self.root)

    def test_current_evidence_snapshot_proposal_yields_metadata_only(self):
        fixture = EvidenceFixture()
        result = self.run_preview(fixture)
        self.assertEqual([name for name, _ in fixture.events], ["authorize", "range", "blob", "authorize", "authorize"])
        for name, value in fixture.events:
            if name == "authorize":
                self.assertEqual(value, {"case": CASE, "association": ASSOCIATION,
                                         "principal": PRINCIPAL, "token": AUTHENTICATED.token_digest})
        self.assertEqual(fixture.events[1][1], {"case": CASE, "principal": PRINCIPAL, "id": ASSOCIATION})
        self.assertEqual(fixture.events[2][1], self.root / "blobs" / DIGEST)
        self.assertEqual(result["before"]["snapshot_sha256"], self.selection.snapshot_sha256)
        self.assertEqual(result["changed_members"], [{"path": MEMBER, "before_sha256": DIGEST,
            "after_sha256": sha256(REPLACEMENT).hexdigest(), "before_bytes": len(ORIGINAL),
            "after_bytes": len(REPLACEMENT)}])
        self.assertEqual((result["application"], result["execution"]), ("not_performed", "not_performed"))
        self.assertNotIn("theme =", json.dumps(result))
        self.assertEqual(self.selection.snapshot.content_for(MEMBER), ORIGINAL)
        self.assertEqual(fixture.open_checkouts, 0)

    def test_denial_before_read_after_read_and_before_return(self):
        for denied_at, reads in ((1, 0), (2, 1), (3, 1)):
            fixture = EvidenceFixture()
            fixture.denied_at = {denied_at}
            with self.subTest(denied_at=denied_at), self.assertRaises(Problem) as caught:
                self.run_preview(fixture)
            self.assertEqual(caught.exception.status, 404)
            self.assertEqual([name for name, _ in fixture.events].count("blob"), reads)
            self.assertEqual(fixture.open_checkouts, 0)

    def test_revised_or_corrupt_evidence_is_refused(self):
        fixture = EvidenceFixture()
        fixture.bump_at = {2}
        with self.assertRaises(Problem) as caught:
            self.run_preview(fixture)
        self.assertEqual(caught.exception.status, 409)
        fixture = EvidenceFixture()
        fixture.stored = b"x" * len(ORIGINAL)
        with self.assertRaises(Problem) as caught:
            self.run_preview(fixture)
        self.assertEqual(caught.exception.status, 503)
        fixture = EvidenceFixture()
        with self.assertRaises(Problem) as caught:
            self.run_preview(fixture, replace(self.selection, association_revision=6))
        self.assertEqual(caught.exception.status, 409)
        self.assertEqual([name for name, _ in fixture.events], ["authorize"])

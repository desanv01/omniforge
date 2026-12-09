"""Compose the actual request path with private synthetic storage and fake grant rows."""
from contextlib import closing
from hashlib import sha256
from tempfile import TemporaryDirectory
from pathlib import Path
import unittest
from unittest.mock import patch

from starlette.requests import Request

from services.api.errors import Problem
from services.api.source import preview_boundary, preview_composition
import test_preview_catalog as catalog_fixture
from test_authorized_preview import ASSOCIATION, AUTHENTICATED, CASE, DIGEST, ORIGINAL, REPLACEMENT, EvidenceFixture, raw_export
from test_preview_boundary import inline_worker


class PreviewCompositionTests(unittest.TestCase):
    def setUp(self):
        catalog = catalog_fixture.PreviewCatalogTests()
        self.addCleanup(catalog.doCleanups)
        catalog.setUp()
        catalog.publisher.publish(catalog.binding, catalog.bundle)
        self.catalog_root = catalog.root
        scratch = TemporaryDirectory(prefix="source-preview-evidence-")
        self.addCleanup(scratch.cleanup)
        self.evidence_root = Path(scratch.name).resolve()
        blobs = self.evidence_root / "blobs"
        blobs.mkdir()
        self.blob = blobs / DIGEST
        self.blob.write_bytes(ORIGINAL)
        self.engine = EvidenceFixture()

    def bindings(self):
        return preview_composition.compose_preview_bindings(enabled=True, engine=self.engine,
            evidence_root=self.evidence_root, catalog_root=self.catalog_root)

    def invoke(self, bindings, body):
        chunks = iter((body[:64], body[64:]))
        remaining = 2

        async def receive():
            nonlocal remaining
            remaining -= 1
            return {"type": "http.request", "body": next(chunks), "more_body": remaining > 0}

        request = Request({"type": "http", "method": "POST", "headers": [(b"content-type", b"application/json")]}, receive)
        with patch.object(preview_boundary, "run_in_threadpool", inline_worker), closing(
            preview_boundary.preview_request(request, principal=AUTHENTICATED, case_id=CASE,
                                             association_id=ASSOCIATION, bindings=bindings)
        ) as operation:
            try:
                operation.send(None)
            except StopIteration as completed:
                return completed.value
            self.fail("Synthetic request unexpectedly suspended")

    def test_opt_in_request_uses_real_catalog_evidence_and_preview(self):
        result = self.invoke(self.bindings(), raw_export())
        self.assertEqual(result.member.before_sha256, DIGEST)
        self.assertEqual(result.member.after_sha256, sha256(REPLACEMENT).hexdigest())
        self.assertEqual(result.execution, "not_performed")
        self.assertEqual(self.blob.read_bytes(), ORIGINAL)
        self.assertNotIn("theme", result.model_dump_json())
        events = self.engine.events
        self.assertEqual([name for name, _ in events], ["authorize", "authorize", "authorize", "range", "authorize", "authorize"])
        for name, params in events:
            if name == "authorize":
                self.assertEqual(params, dict(case=CASE, association=ASSOCIATION,
                    principal=AUTHENTICATED.principal_id, token=AUTHENTICATED.token_digest))
        self.assertEqual(self.engine.open_checkouts, 0)

    def test_default_off_and_invalid_roots(self):
        self.assertIsNone(preview_composition.compose_preview_bindings())
        with self.assertRaises(Problem) as caught:
            self.invoke(None, raw_export())
        self.assertEqual(caught.exception.code, "source_preview_disabled")
        self.assertEqual(self.engine.events, [])
        with self.assertRaisesRegex(ValueError, "canonical private roots"):
            preview_composition.compose_preview_bindings(enabled=True, engine=self.engine,
                evidence_root=self.evidence_root, catalog_root=self.evidence_root / "absent")

    def test_forged_editor_revision_and_revoked_grant_are_denied(self):
        bindings = self.bindings()
        body = raw_export().replace(b'"association_revision": 7', b'"association_revision": 8')
        with self.assertRaises(Problem) as caught:
            self.invoke(bindings, body)
        self.assertEqual(caught.exception.code, "source_preview_stale")
        self.engine.events.clear()
        self.engine.denied_at = {self.engine.observations + 1}
        with self.assertRaises(Problem) as caught:
            self.invoke(bindings, raw_export())
        self.assertEqual(caught.exception.code, "source_preview_not_found")
        self.assertEqual([name for name, _ in self.engine.events], ["authorize"])

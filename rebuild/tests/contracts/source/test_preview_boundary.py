"""Exercise the unmounted preview boundary with a synthetic ASGI request."""
from contextlib import closing
from dataclasses import replace
from pathlib import Path
import unittest
from unittest.mock import patch
from uuid import UUID

from starlette.requests import Request

from packages.contracts.evidence.models import Provenance
from packages.contracts.source import snapshot as source
from services.api.errors import Problem
from services.api.source import preview_boundary as boundary
from services.api.source.authorized_preview import SourcePreviewSelection
from test_authorized_preview import (
    ASSOCIATION, AUTHENTICATED, CASE, DIGEST, MEMBER, ORIGINAL, EvidenceFixture, raw_export,
)


async def inline_worker(function, *args):
    return function(*args)


class PreviewBoundaryTests(unittest.TestCase):
    def setUp(self):
        provenance = Provenance(source_system="fixture", source_entity="source_tree", source_id="fixture",
                                migration_version="fixture-v1", source_revision="source-v1")
        snapshot = source.build_source_snapshot(source.SourceTreeRequest(
            provenance, (source.SourceFileInput(MEMBER, ORIGINAL, DIGEST, len(ORIGINAL)),),
        ))
        self.selection = SourcePreviewSelection(CASE, 3, ASSOCIATION, 7, DIGEST, MEMBER,
                                                snapshot.snapshot_sha256, snapshot)
        self.fixture = EvidenceFixture()
        self.received = []
        self.consumed = 0
        self.bindings = boundary.PreviewBindings(self.fixture, Path.cwd() / "synthetic-evidence-root",
                                                  self.resolve_selection)

    def resolve_selection(self, principal, case_id, association_id):
        self.received.append((principal, case_id, association_id))
        return self.selection

    def request(self, chunks, *, headers=None, more_after_last=False):
        if headers is None:
            headers = [(b"content-type", b"application/json; charset=UTF-8")]
        pending = iter(chunks)

        async def receive():
            self.consumed += 1
            if self.consumed > len(chunks):
                return {"type": "http.disconnect"}
            return {"type": "http.request", "body": next(pending),
                    "more_body": more_after_last or self.consumed < len(chunks)}

        return Request({"type": "http", "method": "POST", "headers": headers}, receive)

    def preview(self, request, **overrides):
        args = dict(principal=AUTHENTICATED, case_id=CASE, association_id=ASSOCIATION, bindings=self.bindings)
        with patch.object(Path, "is_symlink", return_value=False), patch.object(Path, "is_file", return_value=True), \
             patch.object(Path, "open", autospec=True, side_effect=self.fixture.read), \
             patch.object(boundary, "run_in_threadpool", inline_worker):
            # The finite synthetic receiver and worker complete without socketpair setup.
            with closing(boundary.preview_request(request, **(args | overrides))) as operation:
                try:
                    operation.send(None)
                except StopIteration as completed:
                    return completed.value
                self.fail("Synthetic request unexpectedly suspended")

    def refuses(self, code, request, **overrides):
        with self.assertRaises(Problem) as caught:
            self.preview(request, **overrides)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(caught.exception.message, boundary._ERRORS[code][2])

    def test_streamed_request_uses_authorized_resolver_and_projects_only_metadata(self):
        payload = raw_export()
        request = self.request((payload[:100], payload[100:]))
        result = self.preview(request)
        self.assertEqual(self.received, [(AUTHENTICATED, CASE, ASSOCIATION)])
        self.assertEqual([event for event, _ in self.fixture.events], ["authorize", "range", "blob", "authorize", "authorize"])
        response = result.model_dump(mode="json")
        self.assertEqual(set(response), {"schema_version", "kind", "before", "after", "member",
                                        "application", "execution", "remediation_effectiveness"})
        self.assertEqual(set(response["member"]), {"before_sha256", "after_sha256", "before_bytes", "after_bytes"})
        self.assertEqual(response["member"]["before_sha256"], DIGEST)
        self.assertNotIn("theme", result.model_dump_json())
        self.assertEqual(response["application"], "not_performed")
        self.assertEqual(response["execution"], "not_performed")

    def test_disabled_and_missing_principal_do_not_read_the_body(self):
        self.refuses("source_preview_disabled", self.request((raw_export(),)), bindings=None)
        self.refuses("source_preview_authentication_required", self.request((raw_export(),)), principal=None)
        self.assertEqual(self.consumed, 0)
        self.assertEqual(self.received, [])

    def test_strict_stream_size_headers_length_and_disconnect(self):
        json_header = (b"content-type", b"application/json")
        for code, chunks, headers, open_stream in (
            ("source_preview_media_type", (b"{}",), [json_header, json_header], False),
            ("source_preview_media_type", (b"{}",), [json_header, (b"content-encoding", b"gzip")], False),
            ("source_preview_invalid_request", (b"{}",), [json_header, (b"content-length", b"3")], False),
            ("source_preview_body_too_large", (b"{}",), [json_header, (b"content-length", b"999999")], False),
            ("source_preview_body_too_large", (b" " * boundary.MAX_PROPOSAL_BYTES, b"x"), [json_header], False),
            ("source_preview_invalid_request", (b"{}",), [json_header], True),
        ):
            with self.subTest(code=code, headers=headers):
                self.consumed = 0
                self.refuses(code, self.request(chunks, headers=headers, more_after_last=open_stream))
        self.assertEqual(self.received, [])
        self.assertEqual(self.fixture.events, [])

    def test_foreign_selection_revocation_and_proposal_mismatch_are_fixed_refusals(self):
        admitted = self.selection
        self.selection = replace(admitted, association_id=UUID(int=42))
        self.refuses("source_preview_not_found", self.request((raw_export(),)))
        self.assertEqual(self.fixture.events, [])

        self.selection = admitted
        self.consumed = 0
        self.fixture.denied_at = {1}
        self.refuses("source_preview_not_found", self.request((raw_export(),)))
        self.assertEqual([event for event, _ in self.fixture.events], ["authorize"])

        self.fixture.denied_at.clear()
        self.consumed = 0
        payload = raw_export().replace(b'"case_revision": 3', b'"case_revision": 2')
        self.refuses("source_preview_stale", self.request((payload,)))
        self.consumed = 0
        malformed = raw_export().replace(b'"schema_version": 1', b'"extra": true, "schema_version": 1')
        self.refuses("source_preview_invalid_request", self.request((malformed,)))

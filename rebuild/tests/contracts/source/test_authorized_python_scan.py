"""Run the fixed Python rule on an authorized synthetic committed member."""
import base64
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from infra.source import verify_bundle
from packages.contracts.evidence.models import Provenance
from packages.contracts.source import snapshot as source
from services.api.errors import Problem
from services.api.source import authorized_python_scan as scan
from services.api.source.preview_catalog import PreviewCatalog, PreviewCatalogPublisher
from services.api.source.preview_selection import SourceMemberBinding
from services.api.streams import PrincipalContext
from test_authorized_preview import ARTIFACT, ASSOCIATION, AUTHENTICATED, CASE, SOURCE, EvidenceFixture


class AuthorizedPythonScanTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory(prefix="authorized-python-scan-")
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name).resolve()
        catalog_root, evidence_root = root / "catalog", root / "evidence"
        catalog_root.mkdir()
        blobs = evidence_root / "blobs"
        blobs.mkdir(parents=True)
        self.line = b"from PRIVATE_FIXTURE import *"
        self.body = self.line + b"\nraise RuntimeError('PRIVATE_BODY')\n"
        digest = sha256(self.body).hexdigest()
        member_path = "private/member.py"
        provenance = Provenance(source_system="fixture", source_entity="source_tree", source_id="fixture",
                                source_revision="v1", migration_version="fixture-v1")
        snapshot = source.build_source_snapshot(source.SourceTreeRequest(provenance, (
            source.SourceFileInput(member_path, self.body, digest, len(self.body)),
        )))
        bundle = json.dumps({"schema_version": 1, "kind": "source_capture_bundle", "profile": verify_bundle.PROFILE,
            "snapshot": snapshot.metadata(), "content": [{"sha256": digest, "bytes": len(self.body),
                "base64": base64.b64encode(self.body).decode("ascii")}] }).encode("utf-8")
        binding = SourceMemberBinding(case_id=CASE, association_id=ASSOCIATION, association_revision=7,
            artifact_id=ARTIFACT, source_id=SOURCE, snapshot_sha256=snapshot.snapshot_sha256,
            member_id=snapshot.files[0].id, member_path=member_path, member_sha256=digest, member_bytes=len(self.body))
        publisher = PreviewCatalogPublisher(PreviewCatalog(catalog_root), confirm_committed_member=lambda item: item == binding)
        publisher.publish(binding, bundle)
        self.blob = blobs / digest
        self.blob.write_bytes(self.body)
        self.engine = EvidenceFixture()
        self.engine.row.update(sha256=digest, bytes=len(self.body))
        self.observe = scan.compose_python_observer(enabled=True, engine=self.engine,
                                                     evidence_root=evidence_root, catalog_root=catalog_root)

    def test_receipt_is_bound_to_real_member_without_source_disclosure(self):
        self.assertIsNone(scan.compose_python_observer())
        first = self.observe(AUTHENTICATED, CASE, ASSOCIATION)
        self.assertEqual(first, self.observe(AUTHENTICATED, CASE, ASSOCIATION))
        self.assertEqual((first.outcome, first.case_revision, first.association_revision), ("findings", 3, 7))
        self.assertEqual(first.association_id, str(ASSOCIATION))
        finding, = first.findings
        self.assertEqual((finding.start, finding.end, finding.status), (0, len(self.line), "suspected"))
        self.assertEqual(first.receipt_sha256, sha256(first.canonical_json()).hexdigest())
        for value in (b"PRIVATE_FIXTURE", b"PRIVATE_BODY", b"private/member.py"):
            self.assertNotIn(value, first.canonical_json())
        self.assertEqual(self.blob.read_bytes(), self.body)
        self.assertEqual(self.engine.open_checkouts, 0)

    def test_final_grant_revocation_and_corrupt_storage_deny_receipt(self):
        self.engine.denied_at = {5}
        with self.assertRaises(Problem) as caught:
            self.observe(AUTHENTICATED, CASE, ASSOCIATION)
        self.assertEqual(caught.exception.status, 404)
        self.assertEqual(self.engine.observations, 5)
        self.engine.denied_at.clear()
        self.blob.write_bytes(b"x" * len(self.body))
        with self.assertRaises(Problem) as caught:
            self.observe(AUTHENTICATED, CASE, ASSOCIATION)
        self.assertEqual(caught.exception.status, 503)

    def test_private_failures_are_detached_and_never_retry_the_read(self):
        for target, attribute, original, status, reads in (
            (scan, "_observe", Problem(409, "private", "private", "PRIVATE_BODY"), 409, 0),
            (scan, "bind_read_range", RuntimeError("PRIVATE_BODY"), 503, 0),
            (scan.scanner, "scan_python_wildcard_imports", ValueError("PRIVATE_BODY"), 503, 1),
        ):
            with self.subTest(attribute=attribute):
                self.engine.events.clear()
                with patch.object(target, attribute, side_effect=original) as operation, self.assertRaises(Problem) as caught:
                    self.observe(AUTHENTICATED, CASE, ASSOCIATION)
                operation.assert_called_once()
                refused = caught.exception
                self.assertEqual(refused.status, status)
                self.assertIsNone(refused.__context__)
                self.assertIsNone(refused.__cause__)
                self.assertNotIn("PRIVATE_BODY", refused.message)
                self.assertEqual([event for event, _ in self.engine.events].count("range"), reads)

    def test_uninitialized_and_malformed_principal_are_refused_before_observation(self):
        malformed = object.__new__(PrincipalContext)
        object.__setattr__(malformed, "principal_id", AUTHENTICATED.principal_id)
        object.__setattr__(malformed, "token_digest", b"PRIVATE_BODY")
        for principal in (object.__new__(PrincipalContext), malformed):
            with self.assertRaises(Problem) as caught:
                self.observe(principal, CASE, ASSOCIATION)
            self.assertEqual(caught.exception.status, 404)
            self.assertIsNone(caught.exception.__context__)
            self.assertIsNone(caught.exception.__cause__)
        self.assertEqual(self.engine.events, [])

    def test_hostile_problem_metadata_cannot_invoke_lookup_or_comparison_hooks(self):
        hooks = []

        class HostileDict(dict):
            def get(self, *args):
                hooks.append("get")
                raise AssertionError("PRIVATE_DIAGNOSTIC")

        class CollidingKey:
            def __hash__(self):
                return hash("status")

            def __eq__(self, other):
                hooks.append("comparison")
                raise AssertionError("PRIVATE_DIAGNOSTIC")

        for metadata in (HostileDict(status=409), {CollidingKey(): 409}, {"status": 409, **dict.fromkeys("abcde")}):
            original = Problem(409, "private", "private", "PRIVATE_DIAGNOSTIC")
            original.__dict__ = metadata
            with patch.object(scan, "_observe", side_effect=original), self.assertRaises(Problem) as caught:
                self.observe(AUTHENTICATED, CASE, ASSOCIATION)
            failure = caught.exception
            self.assertEqual((failure.status, failure.category), (503, "storage"))
            self.assertIsNone(failure.__context__)
            self.assertIsNone(failure.__cause__)
            self.assertNotIn("PRIVATE_DIAGNOSTIC", failure.message)
        self.assertEqual(hooks, [])
        self.assertNotIn("range", [event for event, _ in self.engine.events])

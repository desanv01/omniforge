"""V2 portable history, original bytes and isolated journal transaction checks."""
import asyncio
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from fastapi import FastAPI
from starlette.requests import Request

from services.api import case_package as archive, case_restore as destination, case_workspace as workspace
from services.api.contracts import ArtifactAssociation, Case
from services.api.errors import Problem
from services.api.streams import PrincipalContext


def uid(n):
    return UUID(int=n)


def rewrite(wire, metadata):
    """Tamper with the inner history and honestly recompute the metadata checksum."""
    raw = json.dumps(metadata, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return (b'{"metadata":' + raw + b',"metadata_sha256":"' + sha256(raw).hexdigest().encode()
            + b'","originals":' + wire.split(b'","originals":', 1)[1])


class InvestigationPackage(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "blobs").mkdir()
        (self.root / "staging").mkdir()
        original = "Δ repeat\r\nあ repeat\n".encode()
        digest = sha256(original).hexdigest()
        self.original = original
        self.digest = digest
        now = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)
        self.case = Case(id=uid(1), title="Example", objective="Examine the second occurrence",
                         policy_profile_ref="local-read-only-v1", revision=3, created_at=now, updated_at=now)
        origins = [ArtifactAssociation(
            id=uid(i), case_id=self.case.id, artifact_id=uid(5), source_id=uid(i+10),
            bytes=len(original), sha256=digest, original_name="example.txt", media_type="text/plain",
            imported_at=now, publication_status="committed", revision=2) for i in (2, 3)]
        snapshot = archive.Snapshot(case=self.case, origins=origins, notes=[])
        self.legacy = archive.Package(snapshot, snapshot.manifest(), {digest: original})
        self.principal = PrincipalContext(uid(22), "a" * 64)
        start = original.rindex(b"repeat")
        ref = dict(association_id=str(uid(3)), revision=2, start=start, end=start + 6,
                   sha256=digest, alias="E1", passage_sha256=sha256(b"repeat").hexdigest())
        answer = dict(outcome="answered", summary="Second occurrence", gaps=[],
                      claims=[dict(text="Repeated.", supporting=["E1"], contradicting=[],
                                   uncertainty="No context.")])
        turn = dict(id=str(uid(9)), thread_id=str(uid(8)), parent_id=None, promoted=False, branch=False,
                    role="investigator", question="Does this repeat?", status="completed", reason=None,
                    pins=dict(passages=[ref], case_revision=3), result=answer,
                    usage=dict(input_tokens=20, output_tokens=10, cached_tokens=None),
                    cost_micros=18, created_at=now.isoformat(), review=dict(decision="agree", text="Checked."))
        thread = dict(id=str(uid(8)), title="First", archived=False, created_at=now.isoformat(),
                      updated_at=now.isoformat(), items=[turn])
        branch = deepcopy(thread)
        branch.update(id=str(uid(10)), title="Branch", archived=True)
        branch["items"][0].update(id=str(uid(11)), thread_id=branch["id"], parent_id=turn["id"],
                                  branch=True, promoted=True)
        self.history = dict(version=1, case_id=str(self.case.id), threads=[thread, branch])
        self.package = archive.Package(snapshot, snapshot.manifest(), {digest: original}, self.history)
        self.wire = self.package.verify().encode()
        self.fingerprint = sha256(self.wire).hexdigest()
        self.engine = Mock()
        self.transactions = []
        self.engine.begin.side_effect = self.begin
        self.journal = Mock(engine=self.engine, owner=self.principal.principal_id)
        self.journal.guard.return_value = True
        self.journal.export_history.return_value = self.history
        self.journal.restored_history.return_value = self.history

    @contextmanager
    def begin(self):
        conn = Mock(engine=self.engine)
        self.transactions.append(conn)
        try:
            yield conn
        except BaseException:
            conn.rollback()
            raise
        else:
            conn.commit()

    def test_opt_in_and_v1_unchanged(self):
        legacy = self.legacy.encode()
        self.assertNotIn(b"history", legacy)
        self.assertEqual(archive.decode(legacy).encode(), legacy)
        self.assertEqual(archive.decode(legacy, allow_history=True).encode(), legacy)
        with self.assertRaises(ValueError):
            archive.decode(self.wire)
        parsed = archive.decode(self.wire, allow_history=True)
        self.assertEqual(parsed.encode(), self.wire)
        self.assertEqual(parsed.history, self.history)
        self.assertEqual(parsed.preview(self.fingerprint), self.legacy.preview(self.fingerprint))
        self.assertEqual(len(parsed.blobs), 1)
        self.assertTrue(parsed.history["threads"][1]["items"][0]["promoted"])
        metadata = json.loads(self.wire)["metadata"]
        self.assertEqual(metadata["format"], "omniforge-case-v2")
        self.assertEqual(metadata["manifest"], json.loads(legacy)["metadata"]["manifest"])
        for forbidden in (b"session_hash", b"body_sha256", b"credential", b"token_digest",
                          b"owner_id", b"ai_previews", b"reservation", b"lease_until"):
            self.assertNotIn(forbidden, self.wire)

    def test_rehashed_invalid_history_never_reaches_destination(self):
        for mutation in (
            lambda h, t, p: h.update(case_id=str(uid(99))),
            lambda h, t, p: h.update(session_hash="1"*64),
            lambda h, t, p: h["threads"][0].update(title="sk-veryprivatecredentials"),
            lambda h, t, p: t.update(role="chat"),
            lambda h, t, p: t.update(role="verifier"),
            lambda h, t, p: t.update(status="queued"),
            lambda h, t, p: t.update(parent_id=t["id"]),
            lambda h, t, p: t["usage"].update(input_tokens=True),
            lambda h, t, p: t["pins"].update(case_revision=4),
            lambda h, t, p: t["pins"].update(passages=[]),
            lambda h, t, p: t["result"].update(reasoning_content="private"),
            lambda h, t, p: t["result"]["claims"][0].update(supporting=["E8"]),
            lambda h, t, p: t["review"].update(text="wincred:omniforge:v1:" + str(uid(99))),
            lambda h, t, p: p.update(association_id=str(uid(88))),
            lambda h, t, p: p.update(revision=3),
            lambda h, t, p: p.update(sha256="0"*64),
            lambda h, t, p: p.update(passage_sha256="0"*64),
            lambda h, t, p: p.update(alias="E2"),
            lambda h, t, p: p.update(start=0, end=1, passage_sha256=sha256(self.original[:1]).hexdigest()),
            lambda h, t, p: p.update(end=999),
        ):
            metadata = json.loads(self.wire)["metadata"]
            h = metadata["history"]
            turn = h["threads"][0]["items"][0]
            mutation(h, turn, turn["pins"]["passages"][0])
            with self.subTest(line=mutation.__code__.co_firstlineno), self.assertRaises(ValueError):
                archive.decode(rewrite(self.wire, metadata), allow_history=True)

    def test_review_must_pin_same_origin_even_with_identical_original_bytes(self):
        metadata = json.loads(self.wire)["metadata"]
        review = metadata["history"]["threads"][1]["items"][0]
        review["role"] = "verifier"
        valid = rewrite(self.wire, metadata)
        self.assertEqual(archive.decode(valid, allow_history=True).encode(), valid)
        review["pins"]["passages"][0]["association_id"] = str(uid(2))
        with self.assertRaises(ValueError):
            archive.decode(rewrite(self.wire, metadata), allow_history=True)

    def test_mounted_only_with_journal_and_required_revision(self):
        path = "/api/v1/cases/{case_id}/investigation-package"
        for enabled in (False, True):
            app = FastAPI()
            workspace.mount(app, lambda: self.engine, self.root, lambda: self.principal, Mock(), Mock(),
                            ai_journal=(lambda: self.journal) if enabled else None)
            paths = app.openapi()["paths"]
            self.assertEqual(path in paths, enabled)
            self.assertIn("/api/v1/cases/{case_id}/package", paths)
            if enabled:
                params = {p["name"]: p for p in paths[path]["get"]["parameters"]}
                self.assertTrue(params["expected_revision"]["required"])

    def test_export_requires_same_owner_session_case_revision_and_originals(self):
        (self.root / "blobs" / self.digest).write_bytes(self.original)
        with (patch.object(destination, "current_case", return_value=self.case),
              patch.object(destination, "snapshot", return_value=self.package.snapshot)):
            def download(revision=3):
                return workspace._download(self.engine, self.root, self.principal, self.case.id,
                                           revision, ai_journal=self.journal)

            self.journal.owner = uid(999)
            with self.assertRaises(Problem):
                download()
            self.journal.owner = self.principal.principal_id
            with self.assertRaises(Problem):
                download(2)
            self.journal.export_history.assert_not_called()
            self.journal.guard.side_effect = [True, False]
            with self.assertRaises(Problem):
                download()
            self.journal.guard.side_effect = None
            response = download()
            self.assertEqual(response.body, self.wire)
            self.assertEqual(response.headers["X-OmniForge-Package-SHA256"], self.fingerprint)
            self.assertEqual(response.headers["Cache-Control"], "private, no-store")
            self.assertIs(self.journal.export_history.call_args.kwargs["conn"], self.transactions[-1])
            self.journal.export_history.return_value = None
            with self.assertRaises(Problem):
                download()

    def test_streamed_restore_requires_exact_fingerprint_and_enabled_profile(self):
        def request():
            async def receive():
                return {"type": "http.request", "body": self.wire}
            return Request({"type": "http", "headers": [(b"content-type", b"application/json")]}, receive)
        with self.assertRaises(Problem):
            asyncio.run(workspace._package(request()))
        with self.assertRaises(Problem):
            asyncio.run(workspace._package(request(), "0"*64, allow_history=True))
        parsed, digest = asyncio.run(workspace._package(request(), self.fingerprint, allow_history=True))
        self.assertEqual((parsed, digest), (self.package, self.fingerprint))

    def restore(self, states):
        with (patch.object(destination, "_admit_destination", side_effect=states),
              patch.object(destination, "current_case", return_value=self.case),
              patch.object(destination, "snapshot", return_value=self.package.snapshot)):
            return destination.restore(self.engine, self.root, self.principal, self.package,
                                       self.fingerprint, "same", Mock(return_value=None), Mock(),
                                       ai_journal=self.journal)

    def test_atomic_restore_and_replay_readback_only(self):
        self.assertEqual(self.restore(["reviewed", "pending"]), self.case)
        transaction = self.transactions[1]
        self.journal.restore_history.assert_called_once_with(self.case.id, self.history, conn=transaction)
        self.assertEqual(self.journal.restored_history.call_count, 2)
        self.assertIs(self.journal.restored_history.call_args.kwargs["conn"], self.transactions[2])
        self.assertTrue(any("INSERT INTO cases" in str(call.args[0]) for call in transaction.execute.call_args_list))
        self.assertEqual(self.restore(["committed", "committed"]), self.case)
        self.journal.restore_history.assert_called_once()
        self.journal.dispatch.assert_not_called()
        self.journal.claim.assert_not_called()
        self.journal.finish.assert_not_called()
        self.assertEqual((self.root / "blobs" / self.digest).read_bytes(), self.original)

    def test_journal_failure_rolls_back_publication_and_mismatched_readback_refuses(self):
        self.journal.restore_history.side_effect = ValueError("private")
        with self.assertRaises(Problem) as caught:
            self.restore(["reviewed", "pending"])
        self.assertEqual(caught.exception.code, "restore_pending")
        self.transactions[0].commit.assert_called_once()
        self.transactions[1].rollback.assert_called_once()
        self.journal.restore_history.side_effect = None
        self.journal.restored_history.return_value = None
        with self.assertRaises(Problem) as caught:
            self.restore(["pending", "pending"])
        self.assertEqual(caught.exception.code, "restore_conflict")
        self.transactions[-1].rollback.assert_called_once()
        self.journal.restored_history.return_value = self.history
        self.assertEqual(self.restore(["pending", "pending"]), self.case)

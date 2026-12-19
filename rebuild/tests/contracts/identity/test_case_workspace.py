"""Portable case and paired-profile checks. No server, database or external inputs."""
import asyncio
import base64
from contextlib import nullcontext
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from starlette.requests import Request

from infra.core import migrate
from services.api import case_package as archive, case_restore as restore, case_workspace as workspace, db
from services.api.app import create_app
from services.api.contracts import ArtifactAssociation, Case, CaseCreate
from services.api.errors import Problem
from services.api.settings import Settings
from services.api.streams import PrincipalContext


def uid(number):
    return UUID(int=number)


class CaseWorkspaceTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for child in ("blobs", "staging"):
            (self.root / child).mkdir()
        self.data = "Δ repeat\r\nあ repeat\n".encode()
        self.sha = sha256(self.data).hexdigest()
        now = datetime(2026, 12, 19, 12, tzinfo=timezone.utc)
        self.case = Case(id=uid(1), title="Example", objective="Find repeat",
                         policy_profile_ref="local-read-only-v1", revision=4, created_at=now, updated_at=now)
        self.origins = [ArtifactAssociation(
            id=uid(i), case_id=self.case.id, artifact_id=uid(5), source_id=uid(i + 10),
            bytes=len(self.data), sha256=self.sha, original_name="example.txt", media_type="text/plain",
            imported_at=now, publication_status="committed", revision=2) for i in (2, 3)]
        start = self.data.rindex(b"repeat")
        self.note = archive.Note(
            id=uid(4), case_id=self.case.id, author="Original author", case_revision=3,
            association_id=self.origins[1].id, association_revision=2, sha256=self.sha,
            start_byte=start, end_byte=start + 6, text="Check the second occurrence.",
            passage_sha256=sha256(b"repeat").hexdigest(), created_at=now)
        self.snapshot = archive.Snapshot(case=self.case, origins=self.origins, notes=[self.note])
        self.package = archive.Package(self.snapshot, self.snapshot.manifest(), {self.sha: self.data}).verify()
        self.wire = self.package.encode()
        self.principal = PrincipalContext(uid(22), "a" * 64)

    def test_deterministic_package_two_sources_one_original_and_utf8_byte_location(self):
        parsed = archive.decode(bytearray(self.wire))
        self.assertEqual(parsed, self.package)
        self.assertEqual(parsed.encode(), self.wire)
        self.assertEqual(len(parsed.manifest.artifacts), 1)
        self.assertEqual(len(parsed.manifest.associations), 2)
        loc, = parsed.manifest.locations
        self.assertEqual(loc.association_id, self.origins[1].id)
        self.assertEqual(self.data[loc.start:loc.end], b"repeat")
        self.assertGreater(loc.start, self.data.index(b"repeat"))
        self.assertEqual(parsed.manifest.claims[0].verification, "unverified")
        self.assertIn(self.note.text.encode(), parsed.report())
        self.assertNotIn(b"](blobs/", parsed.report())
        self.assertNotIn(b"principal_id", self.wire)
        self.assertNotIn(b"token_hash", self.wire)
        self.assertNotIn(b"case_grants", self.wire)
        self.assertEqual(json.loads(self.wire)["originals"][self.sha], base64.b64encode(self.data).decode())

    def test_literal_note_punctuation_is_not_package_structure(self):
        content = '{' * 2100 + '","[\\],\\u0000'
        self.snapshot.notes[0].text = content
        package = archive.Package(self.snapshot, self.snapshot.manifest(), {self.sha: self.data}).verify()
        restored = archive.decode(bytearray(package.encode()))
        self.assertEqual(restored.snapshot.notes[0].text, content)
        self.assertEqual(restored.encode(), package.encode())
        for raw in (b'["\\u0000"]', b'["\0"]', b'["unterminated]', b'[' * 65 + b']' * 65,
                    b'[{}' + b',{}' * 4096 + b']', b'[[]' + b',[]' * 8191 + b']',
                    b'[0' + b',0' * 65537 + b']'):
            with self.assertRaises(ValueError):
                archive._check_metadata(raw)

    def test_corruption_missing_original_extra_member_tampering_and_bad_manifest_are_rejected(self):
        encoded = base64.b64encode(self.data)
        for altered in (self.wire.replace(encoded, b"A" + encoded[1:]),
                        self.wire.replace(encoded, b""), self.wire.replace(b"Example", b"Changed"),
                        self.wire.replace(b'"originals"', b'"access_grants"'),
                        self.wire.replace(b'{"format"', b'{"format":"duplicate","format"'),
                        self.wire.replace(b'"unverified"', b'"supported"'),
                        self.wire + b" ", self.wire[:-1]):
            with self.assertRaises(ValueError):
                archive.decode(altered)
        self.snapshot.notes[0].passage_sha256 = "0" * 64
        with self.assertRaises(ValueError):
            archive.decode(self.package.encode())

    def test_manifest_refuses_missing_origin_foreign_note_unsafe_path_and_pending(self):
        for attribute, value in (("publication_status", "pending"), ("original_name", "../private"),
                                 ("case_id", uid(33)), ("sha256", "0"*64)):
            changed = self.snapshot.model_copy(deep=True)
            setattr(changed.origins[1], attribute, value)
            with self.assertRaises(ValueError):
                changed.manifest()
        self.snapshot.notes[0].case_id = uid(100)
        with self.assertRaises(ValueError):
            self.snapshot.manifest()
        self.snapshot.notes.clear()
        with self.assertRaises(ValueError):
            self.snapshot.manifest()

    def test_resolution_rechecks_exact_origin_and_original(self):
        target = self.root / "blobs" / self.sha
        target.write_bytes(self.data)
        with patch.object(workspace, "_origin", return_value=self.origins[1]) as read:
            self.assertTrue(workspace._resolve(None, self.root, self.note).resolved)
            read.return_value = self.origins[0]
            self.assertFalse(workspace._resolve(None, self.root, self.note).resolved)
            read.return_value = self.origins[1]
            self.origins[1].revision += 1
            self.assertFalse(workspace._resolve(None, self.root, self.note).resolved)
            self.origins[1].revision -= 1
            target.write_bytes(self.data[:-1] + b"!")
            self.assertFalse(workspace._resolve(None, self.root, self.note).resolved)

    def test_resume_exact_partial_stage_reopen_and_refuse_other_content(self):
        item, = self.package.manifest.artifacts
        stage = self.root / "staging" / ("restore-" + self.sha)
        stage.write_bytes(self.data[:2])
        restore._stage(self.root, item, self.data)
        restore._stage(self.root, item, self.data)
        target = self.root / "blobs" / self.sha
        self.assertEqual(target.read_bytes(), self.data)
        target.write_bytes(b"wrong")
        with self.assertRaises(ValueError):
            restore._stage(self.root, item, self.data)
        self.assertEqual(target.read_bytes(), b"wrong")

    def test_pending_interruption_does_not_insert_and_new_creation_is_blocked(self):
        engine = Mock()
        conn = Mock()
        engine.begin.side_effect = lambda: nullcontext(conn)
        with patch.object(restore, "_admit_destination", side_effect=["reviewed", "pending"]), \
             patch.object(restore, "_stage", side_effect=OSError()), patch.object(restore, "_insert") as insert:
            with self.assertRaises(Problem) as failure:
                restore.restore(engine, self.root, self.principal, self.package,
                                sha256(self.wire).hexdigest(), "same", Mock(), Mock())
            self.assertEqual(failure.exception.code, "restore_pending")
            insert.assert_not_called()
            self.assertIn("state='pending'", str(conn.execute.call_args.args[0]))
        conn.execute.return_value.scalar_one_or_none.return_value = 1
        with self.assertRaises(Problem):
            restore.guard_create(conn)

    def test_preview_binds_owner_destination_and_digest(self):
        conn = Mock()
        result = conn.execute.return_value
        result.scalar_one.return_value = False
        fingerprint = sha256(self.wire).hexdigest()
        slot = {"principal_id": self.principal.principal_id, "case_id": self.case.id,
                "sha256": fingerprint, "state": "reviewed"}
        result.mappings.return_value.one_or_none.return_value = slot
        admit = lambda: restore._admit_destination(conn, self.root, self.principal, self.package, fingerprint)
        self.assertEqual(admit(), "reviewed")
        slot["principal_id"] = uid(999)
        with self.assertRaises(Problem):
            admit()
        slot["principal_id"] = self.principal.principal_id
        slot["sha256"] = "0"*64
        with self.assertRaises(Problem):
            admit()
        slot["sha256"] = fingerprint
        (self.root / "blobs" / self.sha).write_bytes(self.data)
        with self.assertRaises(Problem):
            admit()
        slot["state"] = "pending"
        self.assertEqual(admit(), "pending")

    def _routes(self):
        settings = Settings("postgresql+psycopg://127.0.0.1:5432/omniforge_rebuild_test", self.root)
        engine = db.engine_for(settings)
        self.addCleanup(engine.dispose)
        app = create_app(settings, runtime_engine=engine, expected_migration=migrate.GROUP1,
                         group1_principal_id=self.principal.principal_id)
        self.conn = Mock()
        self.authority = "current"
        self.after_reservation = "current"
        self.mutations = []

        def execute(statement, params=None):
            sql = str(statement)
            result = Mock()
            result.scalar_one_or_none.return_value = True
            result.mappings.return_value.one_or_none.return_value = None
            if "SELECT label FROM principals" in sql:
                self.assertEqual(params, {"id": self.principal.principal_id, "token": self.principal.token_digest})
                self.assertIn("FOR SHARE", sql)
                if self.authority == "rotated":
                    result.scalar_one_or_none.return_value = None
            elif "SELECT c.* FROM cases" in sql:
                self.assertIn("FOR UPDATE OF c" if params["write"] else "FOR SHARE OF c", sql)
                if self.authority != "revoked":
                    result.mappings.return_value.one_or_none.return_value = self.case.model_dump(exclude={"status", "schema_version"})
            elif "FROM artifact_associations a" in sql:
                result.mappings.return_value.one_or_none.return_value = self.origins[1].model_dump()
            elif sql.startswith(("INSERT", "UPDATE")):
                self.mutations.append(sql)
                if sql.startswith("INSERT INTO idempotency"):
                    self.authority = self.after_reservation
            return result

        self.conn.execute.side_effect = execute
        app.state.engine = Mock()
        app.state.engine.connect.side_effect = app.state.engine.begin.side_effect = lambda: nullcontext(self.conn)
        return {r.operation_id: r.endpoint for r in app.routes if getattr(r, "operation_id", None)}

    def _multipart(self, *, filename="example.txt", media="text/plain", after="current"):
        async def receive():
            self.authority = after
            data = (f'--test\r\nContent-Disposition: form-data; name="file"; filename="{filename}"\r\n'
                    f'Content-Type: {media}\r\n\r\n').encode() + self.data + b"\r\n--test--\r\n"
            return {"type": "http.request", "body": data, "more_body": False}
        headers = [(b"content-type", b"multipart/form-data; boundary=test")]
        return Request({"type": "http", "headers": headers}, receive)

    def test_upload_rechecks_after_body_and_before_publication_without_pending_disclosure(self):
        upload = self._routes()["upload_artifact"]
        with patch("services.api.evidence.association", return_value=self.origins[1].model_dump()), \
             patch("services.api.evidence.publish") as publish:
            for stage in ("receive", "publication"):
                for reason, status in (("rotated", 401), ("revoked", 403)):
                    with self.subTest(stage=stage, reason=reason), self.assertRaises(Problem) as failure:
                        self.mutations.clear()
                        self.authority = "current"
                        self.after_reservation = reason if stage == "publication" else "current"
                        request = self._multipart(after=reason if stage == "receive" else "current")
                        asyncio.run(upload(self.case.id, request, self.principal, self.case.revision, None, "test"))
                    self.assertEqual(failure.exception.status, status)
                    self.assertEqual(bool(self.mutations), stage == "publication")
            publish.assert_not_called()

    def test_range_rechecks_current_grant_and_token_after_read(self):
        read = self._routes()["read_artifact_range"]
        for reason, status in (("rotated", 401), ("revoked", 403), ("current", 200)):
            self.authority = "current"
            def bytes_read(*args):
                self.authority = reason
                return self.data
            with patch("services.api.app.bind_read_range", return_value=bytes_read):
                if status == 200:
                    self.assertEqual(read(self.origins[1].id, self.principal, 0, len(self.data)).body, self.data)
                else:
                    with self.assertRaises(Problem) as failure:
                        read(self.origins[1].id, self.principal, 0, len(self.data))
                    self.assertEqual(failure.exception.status, status)

    def test_nonportable_fields_refuse_before_mutations_or_original_bytes(self):
        routes = self._routes()
        for title, objective in (("Password rotation audit", ""), ("Valid", "/private/file")):
            with self.assertRaises(Problem) as failure:
                routes["create_case"](CaseCreate(title=title, objective=objective), uid(22), "key")
            self.assertEqual(failure.exception.code, "nonportable_metadata")
        with self.assertRaises(Problem) as failure:
            workspace._add(self.conn, self.root, self.principal, self.case.id,
                           self.note.model_copy(update={"text": "No password observed"}), "key", Mock(), Mock())
        self.assertEqual(failure.exception.code, "nonportable_metadata")
        for filename, media in (("password.txt", "text/plain"), ("file:stream", "text/plain"),
                                ("example.txt", "application/secret_key")):
            request = self._multipart(filename=filename, media=media)
            with self.assertRaises(Problem) as failure:
                asyncio.run(routes["upload_artifact"](self.case.id, request, self.principal, 4, None, "key"))
            self.assertEqual(failure.exception.code, "nonportable_metadata")
            self.assertNotIn(filename, failure.exception.message)
        self.assertFalse(self.mutations)
        self.assertTrue(all(path.stat().st_size == 0 for path in (self.root / "staging").iterdir()))

    def test_paired_profile_is_opt_in_with_exact_schema_and_principal(self):
        settings = Settings("postgresql+psycopg://127.0.0.1:5432/omniforge_rebuild_test", self.root)
        engine = db.engine_for(settings)
        self.addCleanup(engine.dispose)
        args = dict(runtime_engine=engine, expected_migration=migrate.GROUP1)
        with self.assertRaises(ValueError):
            create_app(settings, **args)
        with self.assertRaises(ValueError):
            create_app(settings, runtime_engine=engine, group1_principal_id=uid(22))
        normal = create_app(settings, runtime_engine=engine)
        integrated = create_app(settings, group1_principal_id=uid(22), **args)
        path = "/api/v1/cases/{case_id}/notes"
        self.assertNotIn(path, normal.openapi()["paths"])
        self.assertIn(path, integrated.openapi()["paths"])
        route = next(route for route in integrated.routes if getattr(route, "path", None) == path)
        paired = route.dependant.dependencies[0].call
        header = (b"x-omniforge-principal", str(uid(22)).encode())
        def request(headers):
            return Request({"type": "http", "headers": headers})
        self.assertEqual(paired(request([header]), self.principal), self.principal)
        for headers, actor in (([], self.principal), ([header, header], self.principal),
                               ([header], PrincipalContext(uid(23), "b"*64))):
            with self.assertRaises(Problem):
                paired(request(headers), actor)
        self.assertEqual(engine.pool.checkedout(), 0)

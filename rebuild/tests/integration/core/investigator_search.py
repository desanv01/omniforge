"""Prepared actual-reader/PostgreSQL proof; Main injects a disposable engine.

Import/discovery perform no DB/file operations. No config discovery or standalone
runner. Each test owns a new private temporary artifact tree; only that tree is
cleaned. Synthetic database rows remain for Main's inspection. An optional
class artifact_root is a Main-supplied parent for the per-test temporary tree.
"""
import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import text

from services.api.db import MIGRATION, migration_at
from services.api.evidence_access import bind_read_range as real_bind_read_range
from services.api.investigator_search import bind_exact_evidence_search, InvestigatorSearchError
from services.api.settings import Settings
from services.api.streams import PrincipalContext
from tests.integration.core.worker_authority import snapshot, schema_projection


PRIVATE_TEXT = "SYNTHETIC_PRIVATE_SEARCH_TEXT"


class InvestigatorSearchCoreProof(unittest.TestCase):
    engine = None
    artifact_root = None

    def setUp(self):
        if self.engine is None:
            raise RuntimeError("Main must inject a dedicated disposable core engine")
        self.baseline = None
        temporary = tempfile.TemporaryDirectory(prefix="omniforge-search-proof-", dir=self.artifact_root)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.root.chmod(0o700)
        for name in ("staging", "blobs"):
            (self.root / name).mkdir(mode=0o700)
        self.addCleanup(self.preserve_originals)
        self.principal, self.foreign_principal = uuid4(), uuid4()
        self.case, self.foreign_case = uuid4(), uuid4()
        self.digest = hashlib.sha256(("public-search:" + str(self.principal)).encode()).hexdigest()
        self.foreign_digest = hashlib.sha256(("public-search:" + str(self.foreign_principal)).encode()).hexdigest()
        self.ids = dict(zip(("primary", "extra", "foreign", "pending", "overflow"), sorted(uuid4() for _ in range(5))))
        self.contents = {
            "primary": ("αxαx " + PRIVATE_TEXT + str(self.ids["primary"])).encode("utf-8"),
            "extra": ("other " + PRIVATE_TEXT + str(self.ids["extra"])).encode(),
            "foreign": ("foreign " + PRIVATE_TEXT + str(self.ids["foreign"])).encode(),
            "pending": ("pending " + PRIVATE_TEXT + str(self.ids["pending"])).encode(),
            "overflow": b"x" * 1001 + (PRIVATE_TEXT + str(self.ids["overflow"])).encode(),
        }
        self.hashes = {name: hashlib.sha256(value).hexdigest() for name, value in self.contents.items()}
        for name, value in self.contents.items():
            # Same digest path convention consumed by the shipped range reader.
            descriptor = os.open(self.blob(name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as output:
                self.assertEqual(output.write(value), len(value))
        with self.engine.begin() as conn:
            self.assertEqual(conn.get_isolation_level(), "READ COMMITTED")
            self.assertEqual(migration_at(conn), MIGRATION)
            self.baseline, self.schema = snapshot(conn), schema_projection(conn)
            for principal, digest in ((self.principal, self.digest), (self.foreign_principal, self.foreign_digest)):
                conn.execute(text("INSERT INTO principals(id,label,token_hash) VALUES(:p,'exact search fixture',:hash)"),
                             {"p": principal, "hash": digest})
            for case in (self.case, self.foreign_case):
                conn.execute(text("""INSERT INTO cases(id,revision,title,objective,policy_profile_ref)
                    VALUES(:c,1,'exact search fixture','','local')"""), {"c": case})
            for principal, case in ((self.principal, self.case), (self.foreign_principal, self.foreign_case)):
                conn.execute(text("INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:p,:c,false)"),
                             {"p": principal, "c": case})
            for name, identifier in self.ids.items():
                artifact = uuid4()
                conn.execute(text("INSERT INTO artifacts(id,sha256,bytes) VALUES(:id,:hash,:size)"),
                             {"id": artifact, "hash": self.hashes[name], "size": len(self.contents[name])})
                conn.execute(text("""INSERT INTO artifact_associations(id,case_id,artifact_id,source_id,
                    original_name,media_type,publication_status,stage_name)
                    VALUES(:id,:case,:artifact,:source,'private-search-name','text/plain',:status,:stage)"""),
                    {"id": identifier, "case": self.foreign_case if name == "foreign" else self.case,
                     "artifact": artifact, "source": uuid4(), "status": "pending" if name == "pending" else "committed",
                     "stage": str(uuid4()) + ".stage"})
        self.context = PrincipalContext(self.principal, self.digest)
        self.foreign_context = PrincipalContext(self.foreign_principal, self.foreign_digest)

    def blob(self, name):
        return self.root / "blobs" / self.hashes[name]

    def preserve_originals(self):
        try:
            if self.baseline is not None:
                with self.engine.connect() as conn:
                    current = snapshot(conn)
                    self.assertTrue(all(not (rows - current[name]) for name, rows in self.baseline.items()),
                                    "Original rows changed")
                    self.assertEqual(schema_projection(conn), self.schema, "Original schema changed")
        finally:
            self.assertEqual(self.engine.pool.checkedout(), 0)

    def bind(self, names=("primary", "extra"), *, context=None):
        return bind_exact_evidence_search(self.engine, self.root, context or self.context, self.case,
                                          tuple(self.ids[name] for name in names))

    def denied(self, callback, code):
        with self.assertRaises(InvestigatorSearchError) as caught:
            callback()
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn(PRIVATE_TEXT, str(caught.exception))
        self.assertNotIn(self.digest, str(caught.exception))

    def test_05_registered_http_search_preserves_case_authority(self):
        with patch.object(Settings, "from_env", return_value=None):
            from services.api.app import create_app
        app = create_app(Settings(self.engine.url.render_as_string(hide_password=False), self.root))
        path = f"/api/v1/cases/{self.case}/evidence/search"
        body = {"query": "α", "association_ids": [str(self.ids["primary"])], "limit": 1}

        def credentials(principal):
            return {"Authorization": "Bearer public-search:" + str(principal)}

        with self.engine.connect() as conn:
            before = snapshot(conn)
        with TestClient(app) as client:
            def search(data=body, principal=self.principal, where=path):
                return client.post(where, headers=credentials(principal) if principal else {}, json=data)

            first = search()
            self.assertEqual(first.status_code, 200)
            self.assertEqual(first.headers["Cache-Control"], "private, no-store")
            page = first.json()
            self.assertEqual([(match["start"], match["end"]) for match in page["matches"]], [(0, 2)])
            self.assertEqual(page["coverage"], "supplied_snapshot_only")
            self.assertIs(page["has_more"], True)
            for private in (PRIVATE_TEXT, "private-search-name", str(self.root), self.digest, "original_bytes"):
                self.assertNotIn(private, first.text)
            following = {**body, "cursor": page["next_cursor"]}
            second = search(following)
            self.assertEqual(second.status_code, 200)
            self.assertEqual([(match["start"], match["end"]) for match in second.json()["matches"]], [(3, 5)])
            self.assertIs(second.json()["has_more"], False)
            stale = search({**following, "query": "x"})
            denied = search(principal=self.foreign_principal)
            absent = search(where=f"/api/v1/cases/{uuid4()}/evidence/search")
            unauthenticated = search(principal=None)
            for response, status, code in ((stale, 409, "stale_cursor"), (denied, 404, "not_found"),
                                           (absent, 404, "not_found"), (unauthenticated, 401, "authentication_required")):
                self.assertEqual(response.status_code, status)
                self.assertEqual(response.json()["code"], code)
                self.assertEqual(response.json()["request_id"], response.headers["X-Request-ID"])
                self.assertEqual(response.headers["Cache-Control"], "private, no-store")
                self.assertNotIn("matches", response.json())
            self.assertEqual(denied.json()["message"], absent.json()["message"])
            self.assertEqual(unauthenticated.headers["WWW-Authenticate"], "Bearer")
            self.assertEqual(app.state.engine.pool.checkedout(), 0)
        self.assertEqual(app.state.engine.pool.checkedout(), 0)
        with self.engine.connect() as conn:
            self.assertEqual(snapshot(conn), before, "Registered search changed durable rows")

    def test_01_real_verified_bytes_multibyte_paging_and_redaction(self):
        with self.engine.connect() as conn:
            self.assertIs(conn.execute(text("SELECT can_write FROM case_grants WHERE principal_id=:p AND case_id=:c"),
                                       {"p": self.principal, "c": self.case}).scalar_one(), False)
            before = snapshot(conn)
        read = self.bind()
        first = read("α", limit=1)
        self.assertEqual([(m.association_id, m.start, m.end) for m in first.matches],
                         [(str(self.ids["primary"]), 0, 2)])
        self.assertEqual(first.total_matches, 2)
        self.assertTrue(first.has_more)
        self.assertEqual(first.coverage, "supplied_snapshot_only")
        second = read("α", limit=1, cursor=first.next_cursor)
        self.assertEqual([(m.start, m.end) for m in second.matches], [(3, 5)])
        self.assertFalse(second.has_more)
        self.assertEqual(first.snapshot_identity, second.snapshot_identity)
        for page in (first, second):
            wire = page.canonical_json()
            for private in (PRIVATE_TEXT, "private-search-name", str(self.root), self.digest, "original_bytes"):
                self.assertNotIn(private, wire)
            self.assertEqual(page.matches[0].sha256, self.hashes["primary"])
            self.assertEqual(page.matches[0].revision, 1)
        empty = self.bind(())("α")
        self.assertEqual(empty.matches, ())
        self.assertEqual(empty.total_matches, 0)
        with self.engine.connect() as conn:
            self.assertEqual(snapshot(conn), before, "Search changed durable rows")
        self.assertEqual(self.engine.pool.checkedout(), 0)

    def test_02_complete_scope_unpublished_revoked_and_rotated_denial(self):
        for names in (("primary", "foreign"), ("primary", "pending")):
            self.denied(lambda names=names: self.bind(names)("α"), "selection_unavailable")
        missing = bind_exact_evidence_search(self.engine, self.root, self.context, self.case, (uuid4(),))
        self.denied(lambda: missing("α"), "selection_unavailable")
        self.denied(lambda: self.bind(context=self.foreign_context)("α"), "forbidden")
        with self.engine.begin() as conn:
            self.assertEqual(conn.execute(text("DELETE FROM case_grants WHERE principal_id=:p AND case_id=:c"),
                                          {"p": self.principal, "c": self.case}).rowcount, 1)
        self.denied(lambda: self.bind()("α"), "forbidden")
        self.denied(lambda: self.bind(())("α"), "forbidden")
        with self.engine.begin() as conn:
            conn.execute(text("INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:p,:c,false)"),
                         {"p": self.principal, "c": self.case})
            self.assertEqual(conn.execute(text("UPDATE principals SET token_hash=:hash WHERE id=:p"),
                {"p": self.principal, "hash": hashlib.sha256(uuid4().bytes).hexdigest()}).rowcount, 1)
        self.denied(lambda: self.bind()("α"), "forbidden")

    def test_03_snapshot_cursor_revision_and_damaged_owned_bytes(self):
        cursor = self.bind()("α", limit=1).next_cursor
        self.denied(lambda: self.bind(("primary",))("α", cursor=cursor), "stale_cursor")
        self.denied(lambda: self.bind()("x", cursor=cursor), "stale_cursor")
        with self.engine.begin() as conn:
            self.assertEqual(conn.execute(text("UPDATE artifact_associations SET revision=revision+1 WHERE id=:id"),
                                          {"id": self.ids["primary"]}).rowcount, 1)
        self.denied(lambda: self.bind()("α", cursor=cursor), "stale_cursor")
        path = self.blob("primary")
        try:
            path.write_bytes(b"wrong fixture bytes")
            self.denied(lambda: self.bind(("primary",))("α"), "reader_failed")
        finally:
            path.write_bytes(self.contents["primary"])
        self.assertEqual(self.bind(("primary",))("α").total_matches, 2)

    def test_04_actual_last_read_mutation_gates_content_outcome(self):
        # Establish the authorized, unchanged real-byte outcome first.
        self.denied(lambda: self.bind(("overflow",))("x"), "match_limit")
        for action, expected in (("revoke", "forbidden"), ("rotate", "forbidden"), ("revise", "stale_selection")):
            reads = []
            with self.engine.connect() as conn:
                before = snapshot(conn)
            def interleave(engine, root, principal, case):
                actual = real_bind_read_range(engine, root, principal, case)
                def read(*args):
                    value = actual(*args)  # Real SQL, file IO and full hash/size verification.
                    self.assertEqual(value, self.contents["overflow"])
                    reads.append(args)
                    with self.engine.begin() as conn:
                        if action == "revoke":
                            changed = conn.execute(text("DELETE FROM case_grants WHERE principal_id=:p AND case_id=:c"),
                                                   {"p": self.principal, "c": self.case}).rowcount
                        elif action == "rotate":
                            changed = conn.execute(text("UPDATE principals SET token_hash=:hash WHERE id=:p"),
                                {"p": self.principal, "hash": hashlib.sha256(uuid4().bytes).hexdigest()}).rowcount
                        else:
                            changed = conn.execute(text("UPDATE artifact_associations SET revision=revision+1 WHERE id=:id"),
                                                   {"id": self.ids["overflow"]}).rowcount
                        self.assertEqual(changed, 1)
                    return value  # Interleave authority only; never replace reader bytes.
                return read
            try:
                with self.subTest(action=action), patch("services.api.investigator_search.bind_read_range", side_effect=interleave):
                    self.denied(lambda: self.bind(("overflow",))("x"), expected)
                    self.assertEqual(len(reads), 1)
                    self.assertEqual(reads[0], (self.ids["overflow"], self.hashes["overflow"], 0,
                                              len(self.contents["overflow"])))
            finally:
                # Restore only this test's newly seeded identities. No deletion
                # of baseline rows, fixture database cleanup or engine disposal.
                with self.engine.begin() as conn:
                    conn.execute(text("""INSERT INTO case_grants(principal_id,case_id,can_write)
                        VALUES(:p,:c,false) ON CONFLICT DO NOTHING"""), {"p": self.principal, "c": self.case})
                    conn.execute(text("UPDATE principals SET token_hash=:hash WHERE id=:p"),
                                 {"p": self.principal, "hash": self.digest})
                    conn.execute(text("UPDATE artifact_associations SET revision=1 WHERE id=:id"),
                                 {"id": self.ids["overflow"]})
            with self.engine.connect() as conn:
                self.assertEqual(snapshot(conn), before, "Denied outcome changed durable state")
            self.assertEqual(self.engine.pool.checkedout(), 0)

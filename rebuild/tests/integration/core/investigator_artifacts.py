"""Prepared metadata-only PostgreSQL proof. Main injects its disposable engine."""
import base64
import hashlib
import unittest
from uuid import uuid4

from sqlalchemy import event, text

from services.api.db import MIGRATION, migration_at
from services.api.investigator_artifacts import bind_artifact_list
from services.api.providers.artifact_list import ArtifactListError
from services.api.streams import PrincipalContext
from tests.integration.core.worker_authority import snapshot, schema_projection


class ArtifactListCoreProof(unittest.TestCase):
    engine = None  # No defaults, config discovery, construction, or runtime ownership.

    def setUp(self):
        if self.engine is None:
            raise RuntimeError("Main must inject a dedicated disposable core engine")
        self.baseline = None
        self.addCleanup(self.preserve_originals)
        with self.engine.begin() as conn:
            self.assertEqual(migration_at(conn), MIGRATION)
            self.baseline, self.schema = snapshot(conn), schema_projection(conn)
            self.principal, self.other_principal = uuid4(), uuid4()
            self.case, self.other_case, self.denied_case = uuid4(), uuid4(), uuid4()
            self.digest = hashlib.sha256(("public-list:" + str(self.principal)).encode()).hexdigest()
            other_digest = hashlib.sha256(("public-list:" + str(self.other_principal)).encode()).hexdigest()
            for identifier, digest in ((self.principal, self.digest), (self.other_principal, other_digest)):
                conn.execute(text("INSERT INTO principals(id,label,token_hash) VALUES(:id,'artifact list fixture',:hash)"),
                             {"id": identifier, "hash": digest})
            for identifier in (self.case, self.other_case, self.denied_case):
                conn.execute(text("INSERT INTO cases(id,revision,title,objective,policy_profile_ref) VALUES(:id,1,'artifact list fixture','','local')"), {"id": identifier})
            for principal, case in ((self.principal, self.case), (self.principal, self.other_case), (self.other_principal, self.case)):
                conn.execute(text("INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:p,:c,false)"), {"p": principal, "c": case})
            self.ids = sorted(uuid4() for _ in range(6))
            for identifier, case, status in zip(self.ids, (self.case,) * 5 + (self.other_case,),
                    ("committed", "pending", "committed", "failed", "committed", "committed")):
                artifact = uuid4()
                conn.execute(text("INSERT INTO artifacts(id,sha256,bytes) VALUES(:id,:hash,12)"),
                             {"id": artifact, "hash": hashlib.sha256(artifact.bytes).hexdigest()})
                conn.execute(text("""INSERT INTO artifact_associations(id,case_id,artifact_id,source_id,original_name,
                    media_type,publication_status,stage_name) VALUES(:id,:case,:artifact,:source,'synthetic-private-name',
                    'text/plain',:status,:stage)"""), {"id": identifier, "case": case, "artifact": artifact,
                    "source": uuid4(), "status": status, "stage": str(uuid4()) + ".stage"})
        self.context = PrincipalContext(self.principal, self.digest)
        self.other_context = PrincipalContext(self.other_principal, other_digest)

    def preserve_originals(self):
        try:
            if self.baseline is not None:
                with self.engine.connect() as conn:
                    current = snapshot(conn)
                    self.assertTrue(all(not (rows - current[name]) for name, rows in self.baseline.items()), "Original rows changed")
                    self.assertTrue(schema_projection(conn) == self.schema, "Original schema changed")
        finally:
            self.assertEqual(self.engine.pool.checkedout(), 0)

    def denied(self, call, arguments, code):
        with self.assertRaises(ArtifactListError) as error:
            call(arguments)
        self.assertEqual(error.exception.code, code)

    def forge(self, anchor):
        # A canonical same-scope cursor is only a hint. SQL must check its anchor.
        return base64.urlsafe_b64encode(b"\x01" + self.principal.bytes + self.case.bytes + anchor.bytes).decode()

    def test_01_published_same_case_keyset_pages_and_read_only_grant(self):
        with self.engine.connect() as conn:
            call = bind_artifact_list(conn, self.context, self.case)
            first = call({"limit": 2})
            self.assertEqual([item.id for item in first.items], [self.ids[0], self.ids[2]])
            self.assertIsNotNone(first.next_cursor)
            second = call({"limit": 2, "cursor": first.next_cursor})
            self.assertEqual([item.id for item in second.items], [self.ids[4]])
            self.assertIsNone(second.next_cursor)
            self.assertNotIn("synthetic-private-name", first.model_dump_json())
            self.assertEqual(set(first.items[0].model_dump()), {"id", "artifact_id", "source_id", "sha256", "bytes", "media_type", "revision"})
            self.assertTrue(conn.in_transaction())
            self.assertFalse(conn.closed)

    def test_02_foreign_principal_case_missing_and_unpublished_anchors(self):
        with self.engine.connect() as conn:
            call = bind_artifact_list(conn, self.context, self.case)
            cursor = call({"limit": 1}).next_cursor
            self.denied(bind_artifact_list(conn, self.context, self.other_case), {"cursor": cursor}, "reader_failed")
            self.denied(bind_artifact_list(conn, self.other_context, self.case), {"cursor": cursor}, "reader_failed")
            for anchor in (self.ids[1], self.ids[3], self.ids[5], uuid4()):
                self.denied(call, {"cursor": self.forge(anchor)}, "reader_failed")
            self.denied(bind_artifact_list(conn, self.context, self.denied_case), {}, "forbidden")

    def test_03_revoked_read_grant_and_rotated_digest_before_sql_page(self):
        with self.engine.begin() as conn:
            conn.execute(text("DELETE FROM case_grants WHERE principal_id=:p AND case_id=:c"), {"p": self.principal, "c": self.case})
        with self.engine.connect() as conn:
            self.denied(bind_artifact_list(conn, self.context, self.case), {}, "forbidden")
        with self.engine.begin() as conn:
            conn.execute(text("INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:p,:c,false)"), {"p": self.principal, "c": self.case})
            conn.execute(text("UPDATE principals SET token_hash=:hash WHERE id=:p"),
                         {"p": self.principal, "hash": hashlib.sha256(uuid4().bytes).hexdigest()})
        with self.engine.connect() as conn:
            self.denied(bind_artifact_list(conn, self.context, self.case), {}, "forbidden")

    def test_04_current_authority_after_real_page_read(self):
        # Two independent connections: no shared row lock hides the revocation.
        for action in ("revoke", "rotate"):
            fired = False
            def mutate(connection, cursor, statement, parameters, context, many):
                nonlocal fired
                if fired or "cursor_anchor_valid" not in statement:
                    return
                fired = True
                with self.engine.begin() as other:
                    if action == "revoke":
                        changed = other.execute(text("DELETE FROM case_grants WHERE principal_id=:p AND case_id=:c"),
                                                {"p": self.principal, "c": self.case}).rowcount
                    else:
                        changed = other.execute(text("UPDATE principals SET token_hash=:hash WHERE id=:p"),
                            {"p": self.principal, "hash": hashlib.sha256(uuid4().bytes).hexdigest()}).rowcount
                    self.assertEqual(changed, 1)
            try:
                with self.engine.connect() as conn:
                    event.listen(conn, "after_cursor_execute", mutate)
                    try:
                        self.denied(bind_artifact_list(conn, self.context, self.case), {"limit": 1}, "forbidden")
                        self.assertTrue(fired)
                    finally:
                        event.remove(conn, "after_cursor_execute", mutate)
            finally:
                with self.engine.begin() as conn:
                    conn.execute(text("INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:p,:c,false) ON CONFLICT DO NOTHING"),
                                 {"p": self.principal, "c": self.case})
                    conn.execute(text("UPDATE principals SET token_hash=:hash WHERE id=:p"), {"p": self.principal, "hash": self.digest})

    def test_05_cursor_anchor_must_still_be_committed(self):
        with self.engine.connect() as conn:
            cursor = bind_artifact_list(conn, self.context, self.case)({"limit": 1}).next_cursor
        with self.engine.begin() as conn:
            conn.execute(text("UPDATE artifact_associations SET publication_status='pending' WHERE id=:id"), {"id": self.ids[0]})
        with self.engine.connect() as conn:
            self.denied(bind_artifact_list(conn, self.context, self.case), {"cursor": cursor}, "reader_failed")


if __name__ == "__main__":
    raise SystemExit("Main must explicitly inject an owned disposable PostgreSQL engine")

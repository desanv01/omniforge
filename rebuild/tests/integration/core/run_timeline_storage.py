"""Prepared PostgreSQL timeline proof; Main explicitly injects its owned engine.

No configuration discovery, engine construction, standalone runner, worker or
scheduler execution. Import and test discovery perform no database operations.
Synthetic rows remain in the disposable database for Main's inspection.
"""
import hashlib
import json
import unittest
from uuid import uuid4

from sqlalchemy import event, text

from services.api.db import MIGRATION, migration_at
from services.api.runs.contracts import RunCreate
from services.api.runs.repository import insert_queued
from services.api.runs.timeline_storage import bind_run_timeline_storage, RunTimelineStorageError
from services.api.streams import PrincipalContext
from tests.integration.core.worker_authority import snapshot, schema_projection


PAYLOAD_SENTINEL = "PRIVATE_SYNTHETIC_TIMELINE_PAYLOAD_MUST_NOT_ESCAPE"


class RunTimelineStorageCoreProof(unittest.TestCase):
    engine = None

    def setUp(self):
        if self.engine is None:
            raise RuntimeError("Main must inject a dedicated disposable core engine")
        self.baseline = None
        self.addCleanup(self.preserve_originals)
        with self.engine.begin() as conn:
            self.assertEqual(conn.get_isolation_level(), "READ COMMITTED")
            self.assertEqual(migration_at(conn), MIGRATION)
            self.baseline, self.schema = snapshot(conn), schema_projection(conn)
            self.principal, self.foreign_principal = uuid4(), uuid4()
            self.case, self.foreign_case = uuid4(), uuid4()
            self.digest = hashlib.sha256(("public-timeline:" + str(self.principal)).encode()).hexdigest()
            self.foreign_digest = hashlib.sha256(("public-timeline:" + str(self.foreign_principal)).encode()).hexdigest()
            for principal, digest in ((self.principal, self.digest), (self.foreign_principal, self.foreign_digest)):
                conn.execute(text("INSERT INTO principals(id,label,token_hash) VALUES(:id,'timeline fixture',:hash)"),
                             {"id": principal, "hash": digest})
            for case in (self.case, self.foreign_case):
                conn.execute(text("""INSERT INTO cases(id,revision,title,objective,policy_profile_ref)
                    VALUES(:id,1,'timeline fixture','','local')"""), {"id": case})
            for principal, case in ((self.principal, self.case), (self.foreign_principal, self.foreign_case)):
                conn.execute(text("INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:p,:c,false)"),
                             {"p": principal, "c": case})
            # Persist admission metadata only. No dispatcher or worker is invoked.
            self.run = insert_queued(conn, self.principal, self.case, RunCreate()).id
            self.foreign_run = insert_queued(conn, self.foreign_principal, self.foreign_case, RunCreate()).id
            conn.execute(text("""UPDATE run_events SET payload=CAST(:payload AS jsonb)
                WHERE run_id=:run AND sequence=1"""),
                {"run": self.run, "payload": json.dumps({"private": PAYLOAD_SENTINEL})})
            for sequence, kind in ((2, "succeeded"), (3, "cleanup_unresolved")):
                conn.execute(text("""INSERT INTO run_events(run_id,sequence,type,payload)
                    VALUES(:run,:sequence,:kind,CAST(:payload AS jsonb))"""),
                    {"run": self.run, "sequence": sequence, "kind": kind,
                     "payload": json.dumps({"private": PAYLOAD_SENTINEL})})
            conn.execute(text("UPDATE runs SET next_event_sequence=4 WHERE id=:run"), {"run": self.run})
        self.context = PrincipalContext(self.principal, self.digest)
        self.foreign_context = PrincipalContext(self.foreign_principal, self.foreign_digest)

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

    def denied(self, callback, code):
        with self.assertRaises(RunTimelineStorageError) as caught:
            callback()
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn(PAYLOAD_SENTINEL, str(caught.exception))

    def test_01_bounded_pages_empty_ahead_and_payload_free_projection(self):
        observed_queries = []
        def observe(connection, cursor, statement, parameters, context, many):
            if "FROM run_events" in statement:
                observed_queries.append(statement)
        with self.engine.connect() as conn:
            self.assertFalse(conn.execute(text("SELECT can_write FROM case_grants WHERE principal_id=:p AND case_id=:c"),
                                          {"p": self.principal, "c": self.case}).scalar_one())
            before = snapshot(conn)
            event.listen(conn, "after_cursor_execute", observe)
            try:
                read = bind_run_timeline_storage(conn, self.context, self.run)
                first = read(limit=2)
                self.assertEqual([entry.sequence for entry in first.entries], [1, 2])
                self.assertEqual([entry.event_type for entry in first.entries], ["queued", "succeeded"])
                self.assertTrue(first.has_more)
                self.assertTrue(first.partial)
                self.assertEqual(first.next_after, 2)
                self.assertTrue(first.entries[1].terminal_looking_label)
                self.assertEqual(first.authority, "supplied_metadata_only")
                second = read(after_sequence=first.next_after, limit=2)
                self.assertEqual([entry.sequence for entry in second.entries], [3])
                self.assertEqual(second.next_after, 3)
                self.assertFalse(second.has_more)
                self.assertTrue(second.partial)
                self.assertTrue(second.entries[0].cleanup_label)
                empty = read(after_sequence=3, limit=2)
                self.assertEqual(empty.entries, ())
                self.assertEqual(empty.next_after, 3)
                self.assertFalse(empty.has_more)
                self.denied(lambda: read(after_sequence=4, limit=2), "cursor_ahead")
                self.denied(lambda: read(limit=101), "invalid_window")
                for page in (first, second, empty):
                    wire = page.canonical_json()
                    self.assertNotIn(PAYLOAD_SENTINEL, wire)
                    self.assertNotIn("payload", wire)
                    self.assertNotIn("scope_snapshot", wire)
                    self.assertNotIn(str(self.case), wire)
                self.assertTrue(conn.in_transaction())
                self.assertFalse(conn.closed)
            finally:
                event.remove(conn, "after_cursor_execute", observe)
            self.assertTrue(observed_queries)
            self.assertTrue(all("payload" not in query.lower() and "scope_snapshot" not in query.lower()
                                for query in observed_queries))
            self.assertEqual(snapshot(conn), before, "Read-only projection changed durable rows")

    def test_02_foreign_missing_revoked_and_rotated_access(self):
        with self.engine.connect() as conn:
            for principal, run in ((self.context, self.foreign_run), (self.foreign_context, self.run),
                                   (self.context, uuid4())):
                self.denied(lambda principal=principal, run=run:
                            bind_run_timeline_storage(conn, principal, run)(limit=1), "forbidden")
        with self.engine.begin() as conn:
            self.assertEqual(conn.execute(text("DELETE FROM case_grants WHERE principal_id=:p AND case_id=:c"),
                                          {"p": self.principal, "c": self.case}).rowcount, 1)
        with self.engine.connect() as conn:
            self.denied(lambda: bind_run_timeline_storage(conn, self.context, self.run)(limit=1), "forbidden")
        with self.engine.begin() as conn:
            conn.execute(text("INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:p,:c,false)"),
                         {"p": self.principal, "c": self.case})
            self.assertEqual(conn.execute(text("UPDATE principals SET token_hash=:hash WHERE id=:p"),
                {"p": self.principal, "hash": hashlib.sha256(uuid4().bytes).hexdigest()}).rowcount, 1)
        with self.engine.connect() as conn:
            self.denied(lambda: bind_run_timeline_storage(conn, self.context, self.run)(limit=1), "forbidden")
            self.assertFalse(conn.closed)

    def test_03_grant_revoked_after_guarded_page_before_disclosure(self):
        fired = False
        def revoke(connection, cursor, statement, parameters, context, many):
            nonlocal fired
            if fired or "FROM run_events" not in statement:
                return
            fired = True
            # Separate committed transaction; the caller's READ COMMITTED
            # return check must see the new authority after this page snapshot.
            with self.engine.begin() as other:
                self.assertEqual(other.execute(text("DELETE FROM case_grants WHERE principal_id=:p AND case_id=:c"),
                                               {"p": self.principal, "c": self.case}).rowcount, 1)
        with self.engine.connect() as conn:
            before = snapshot(conn)
            event.listen(conn, "after_cursor_execute", revoke)
            try:
                self.denied(lambda: bind_run_timeline_storage(conn, self.context, self.run)(limit=1), "forbidden")
                self.assertTrue(fired, "Guarded page query hook did not execute")
                self.assertTrue(conn.in_transaction())
                self.assertFalse(conn.closed)
            finally:
                event.remove(conn, "after_cursor_execute", revoke)
                if fired:
                    with self.engine.begin() as other:
                        other.execute(text("""INSERT INTO case_grants(principal_id,case_id,can_write)
                            VALUES(:p,:c,false) ON CONFLICT DO NOTHING"""), {"p": self.principal, "c": self.case})
            self.assertEqual(snapshot(conn), before, "Denied return changed journal or retained authority")

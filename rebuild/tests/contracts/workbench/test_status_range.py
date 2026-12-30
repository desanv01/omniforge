"""Synthetic status concurrency and Workbench citation authority. No service or database."""
import asyncio
from contextlib import contextmanager, nullcontext
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from time import perf_counter
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import uuid4

from fastapi import FastAPI
from starlette.exceptions import HTTPException

from services.api import app, db
from services.api.errors import Problem
from services.api.workbench import health, measure


class Timings(TestCase):
    def test_sql_classes_are_request_local_and_omit_statement_text(self):
        listeners = {}
        timing = measure.Timing(perf_counter())
        token = measure.current.set(timing)
        try:
            with patch.object(measure.event, "listen", side_effect=lambda _, key, fn: listeners.update({key: fn})):
                measure.observe(object())
            for table in ("principals", "case_grants", "workbench_spaces", "defense_exposures", "alembic_version"):
                args = (None, None, f"SELECT 'private' FROM {table}", (), SimpleNamespace(), False)
                listeners["before_cursor_execute"](*args)
                listeners["after_cursor_execute"](*args)
        finally:
            measure.current.reset(token)
        self.assertEqual(timing.statements, 5)
        self.assertEqual(set(timing.phases), {"sql_scope", "sql_principal", "sql_schema", "sql_grant", "sql_exposure"})
        self.assertNotIn("private", timing.header())
        self.assertFalse(measure.Timing(perf_counter()).phases)


class Status(TestCase):
    def check(self, local, history, owner):
        api = FastAPI()
        health.mount(api, None, None, lambda: None, local, history, lambda: {"verified": False})
        endpoint = next(route.endpoint for route in api.routes if getattr(route, "operation_id", None)
                        == "workbench_status")
        request = SimpleNamespace(state=SimpleNamespace(check_defense_owner=owner))
        with patch.object(health, "space", return_value=512):
            return asyncio.run(endpoint(request))

    def test_overlap_unavailable_history_and_sanitized_timings(self):
        both = Barrier(2, timeout=5)
        finished = []

        def local():
            both.wait()
            finished.append("local")
            return SimpleNamespace(database=SimpleNamespace(ready=True), artifacts=SimpleNamespace(ready=True))

        def history():
            with measure.phase("history_connect"), measure.phase("private endpoint"):
                both.wait()
                finished.append("history")
                raise OSError("private endpoint")

        timing = measure.Timing(perf_counter())
        token = measure.current.set(timing)
        try:
            result = self.check(local, history, lambda: self.assertCountEqual(finished, ["history", "local"]))
        finally:
            measure.current.reset(token)
        self.assertIsNone(measure.current.get())
        states = {item.id: item.state for item in result.services}
        self.assertEqual((states["core"], states["history"], states["recovery"]),
                         ("ready", "unavailable", "unverified"))
        header = timing.header()
        for label in ("history_connect", "health_queue", "history_queue", "free_space", "proof", "status_queue"):
            self.assertIn(label + ";dur=", header)
        for missing in ("history_query", "private", "range_grant"):
            self.assertNotIn(missing, header + result.model_dump_json())

    def test_session_loss_after_probe_and_no_stale_status(self):
        dependency = SimpleNamespace(ready=True)
        local = lambda: SimpleNamespace(database=dependency, artifacts=dependency)
        history = Mock(side_effect=[True, False, True])
        for expected in ("ready", "unavailable"):
            result = self.check(local, history, Mock())
            self.assertEqual(next(item.state for item in result.services if item.id == "history"), expected)
        with self.assertRaises(Problem) as failure:
            self.check(local, history, Mock(side_effect=Problem(401, "ended", "unauthenticated", "Sign in")))
        self.assertEqual(failure.exception.status, 401)
        self.assertEqual(history.call_count, 3)


class Citation(TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        (root / "blobs").mkdir()
        self.bytes = b"first passage " + b"_" * 65520 + b"second passage"
        self.start = self.bytes.rindex(b"passage")
        digest = sha256(self.bytes).hexdigest()
        self.path = root / "blobs" / digest
        self.path.write_bytes(self.bytes)
        self.item = dict(id=uuid4(), case_id=uuid4(), case_revision=2, revision=1, review_epoch=uuid4(),
                         can_write=True, original_name="B.txt", publication_status="committed",
                         bytes=len(self.bytes), sha256=digest)
        self.context = SimpleNamespace(principal_id=uuid4(), token_digest="synthetic")
        self.owner = Mock()
        self.request = SimpleNamespace(state=SimpleNamespace(check_defense_owner=self.owner))
        engine = Mock()
        self.engine = engine
        self.conn = Mock()
        engine.connect.side_effect = engine.begin.side_effect = lambda: nullcontext(self.conn)
        with patch.object(app, "admit_runtime_engine"):
            api = app.create_app(SimpleNamespace(artifact_root=root), runtime_engine=engine,
                                 expected_migration=db.GROUP5_MIGRATION, group1_principal_id=self.context.principal_id,
                                 defense_owner=Mock())
        self.read = next(route.endpoint for route in api.routes if getattr(route, "operation_id", None)
                         == "read_artifact_range")
        self.current_case = self.enterContext(patch("services.api.case_restore.current_case"))
        self.sql = []
        self.initial = self.item
        self.final = self.item

        def execute(statement, params):
            sql = str(statement)
            self.sql.append(sql)
            result = Mock()
            if "artifact_associations" in sql:
                self.assertIn("g.review_epoch", sql)
                self.assertIn("g.principal_id=:p", sql)
                self.assertIn("origin.id=:id", sql)
                self.assertEqual(params, dict(id=self.item["id"], p=self.context.principal_id))
                result.mappings.return_value.one_or_none.return_value = (
                    self.final if "FOR SHARE" in sql else self.initial)
            return result

        self.conn.execute.side_effect = execute

    def open_second(self):
        return self.read(self.item["id"], self.context, self.start, self.start + 7, self.request)

    def test_exact_second_passage_and_one_authorized_snapshot_per_side(self):
        timing = measure.Timing(perf_counter())
        token = measure.current.set(timing)
        try:
            result = self.open_second()
        finally:
            measure.current.reset(token)
        self.assertEqual(result.body, b"passage")
        self.assertEqual(result.headers["X-Artifact-SHA256"], self.item["sha256"])
        self.assertEqual(result.headers["X-Start-Byte"], str(self.start))
        self.assertEqual(result.headers["X-End-Byte"], str(self.start + 7))
        self.assertEqual(len(self.sql), 3)
        self.assertNotIn("FOR SHARE", self.sql[0])
        self.assertIn("FOR SHARE", self.sql[1])
        self.assertIn("INSERT INTO defense_exposures", self.sql[2])
        self.current_case.assert_called_once_with(self.conn, self.context, self.item["case_id"])
        self.assertEqual(self.owner.call_count, 2)
        self.assertTrue({"checkout", "range_grant", "range_file", "range_digest", "range_final", "exposure"}
                        <= timing.phases.keys())
        for private in (self.item["sha256"], str(self.item["case_id"]), "B.txt", "passage"):
            self.assertNotIn(private, timing.header())

    def test_session_ends_during_exposure_write_rolls_back(self):
        result = []

        @contextmanager
        def transaction():
            try:
                yield self.conn
            except Problem:
                result.append("rollback")
                raise
            else:
                result.append("commit")

        self.engine.begin.side_effect = transaction
        self.owner.side_effect = [None, Problem(401, "ended", "unauthenticated", "Sign in")]
        with self.assertRaises(Problem) as failure:
            self.open_second()
        self.assertEqual(failure.exception.status, 401)
        self.assertIn("INSERT INTO defense_exposures", self.sql[-1])
        self.assertEqual(result, ["rollback"])

    def test_changes_during_read_refuse_before_audit(self):
        for changes in (dict(review_epoch=uuid4()), dict(can_write=False), dict(case_revision=3),
                        dict(revision=2), dict(id=uuid4(), original_name="A.txt")):
            self.final = dict(self.item, **changes)
            with self.subTest(changes=changes), self.assertRaises(Problem) as failure:
                self.open_second()
            self.assertEqual(failure.exception.status, 409)
        self.current_case.side_effect = Problem(403, "grant_required", "forbidden", "Grant required")
        with self.assertRaises(Problem) as failure:
            self.open_second()
        self.assertEqual(failure.exception.status, 403)
        self.assertFalse(any("defense_exposures" in sql for sql in self.sql))

    def test_missing_initial_grant_tampering_outside_interval_and_owner_loss(self):
        self.initial = None
        with patch.object(app, "_verified_bytes") as read, self.assertRaises(HTTPException) as failure:
            self.open_second()
        self.assertEqual(failure.exception.status_code, 404)
        read.assert_not_called()
        self.initial = self.item
        self.path.write_bytes(b"!" + self.bytes[1:])
        with self.assertRaises(Problem) as failure:
            self.open_second()
        self.assertEqual(failure.exception.status, 503)
        self.path.write_bytes(self.bytes)
        self.owner.side_effect = Problem(401, "ended", "unauthenticated", "Sign in")
        with self.assertRaises(Problem) as failure:
            self.open_second()
        self.assertEqual(failure.exception.status, 401)
        self.current_case.assert_not_called()

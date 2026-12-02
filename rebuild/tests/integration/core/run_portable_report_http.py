"""Prepared HTTP/PostgreSQL proof; Main must inject a dedicated migrated engine.

No engine construction, config discovery, server start or DB action on import.
Only the explicit test methods use the injected engine and in-process TestClient.
"""
from contextlib import contextmanager
import importlib
import unittest
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import event

from services.api.db import MIGRATION, migration_at
from services.api.settings import Settings
from tests.integration.core import run_timeline_storage as timeline_fixture
from tests.integration.core.worker_authority import snapshot, schema_projection


class _EngineLease:
    """Test-only app seam: application shutdown never disposes Main's engine."""
    def __init__(self, engine):
        self.engine = engine
        self.dispose_calls = 0

    def connect(self):
        return self.engine.connect()

    def dispose(self):
        self.dispose_calls += 1


class PortableRunReportHttpCoreProof(unittest.TestCase):
    engine = None
    setUp = timeline_fixture.RunTimelineStorageCoreProof.setUp
    preserve_originals = timeline_fixture.RunTimelineStorageCoreProof.preserve_originals

    def checkpoint(self):
        with self.engine.connect() as conn:
            self.assertEqual(conn.get_isolation_level(), "READ COMMITTED")
            self.assertEqual(migration_at(conn), MIGRATION)
            return snapshot(conn), schema_projection(conn), migration_at(conn)

    @contextmanager
    def client(self):
        # Patch before module bootstrap, including its module-level app creation.
        # No Settings construction, config path, engine_for or dependency override.
        with patch.object(Settings, "from_env", return_value=None):
            module = importlib.import_module("services.api.app")
            app = module.create_app(settings=None)
        lease = _EngineLease(self.engine)
        app.state.engine = lease
        try:
            with TestClient(app) as client:
                yield client
        finally:
            self.assertEqual(lease.dispose_calls, 1)
            self.assertEqual(self.engine.pool.checkedout(), 0)

    def headers(self, foreign=False):
        # The accepted fixture stores SHA256 of these fresh synthetic preimages.
        principal = self.foreign_principal if foreign else self.principal
        return {"Authorization": "Bearer public-timeline:" + str(principal)}

    def path(self, run=None):
        return "/api/v1/runs/" + str(self.run if run is None else run) + "/report"

    def response(self, client, path, status, *, headers=None):
        result = client.get(path, headers=self.headers() if headers is None else headers)
        self.assertEqual(result.status_code, status)
        self.assertEqual(result.headers["cache-control"], "private, no-store")
        self.assertEqual(result.headers["content-type"], "application/json")
        self.assertNotIn(timeline_fixture.PAYLOAD_SENTINEL, result.text)
        self.assertNotIn("PRIVATE", result.text)
        self.assertNotIn(b'"payload"', result.content)
        # Auth and route each own their real connection scope; both exited before
        # TestClient returns response bytes. No connection is retained by export.
        self.assertEqual(self.engine.pool.checkedout(), 0)
        if status != 200:
            self.assertEqual(result.headers["x-request-id"], result.json()["request_id"])
        return result

    def test_01_real_authorized_partial_resume_and_empty_metadata_json(self):
        before = self.checkpoint()
        with self.client() as client:
            first = self.response(client, self.path() + "?limit=2", 200).json()
            timeline = first["windows"][0]["timeline"]
            self.assertEqual(timeline["run_id"], str(self.run))
            self.assertEqual([row["sequence"] for row in timeline["entries"]], [1, 2])
            self.assertEqual([row["event_type"] for row in timeline["entries"]], ["queued", "succeeded"])
            self.assertEqual((timeline["after_sequence"], timeline["next_after"], timeline["has_more"], timeline["partial"]),
                             (0, 2, True, True))
            resumed = self.response(client, self.path() + "?after=2&limit=2", 200).json()
            next_timeline = resumed["windows"][0]["timeline"]
            self.assertEqual([row["sequence"] for row in next_timeline["entries"]], [3])
            self.assertEqual(next_timeline["entries"][0]["event_type"], "cleanup_unresolved")
            self.assertEqual((next_timeline["next_after"], next_timeline["has_more"], next_timeline["partial"]),
                             (3, False, True))
            empty = self.response(client, self.path() + "?after=3&limit=2", 200).json()
            self.assertEqual(empty["windows"][0]["timeline"]["entries"], [])
            self.assertEqual(empty["windows"][0]["timeline"]["next_after"], 3)
            for body in (first, resumed, empty):
                self.assertEqual(body["evidence"], [])
                self.assertEqual(body["windows"][0]["location_ids"], [])
                self.assertEqual(body["claim_verification"], "not_performed")
                self.assertEqual(body["cleanup"], "not_inferred_from_labels_or_absence")
                self.assertEqual(body["journal_completeness"], "not_attested_caller_boundaries_only")
        self.assertEqual(self.checkpoint(), before, "HTTP export changed rows/schema/migration checkpoint")

    def test_02_inaccessible_missing_and_foreign_caller_have_equal_fixed_404(self):
        before = self.checkpoint()
        with self.client() as client:
            responses = (
                self.response(client, self.path(self.foreign_run) + "?after=4", 404),
                self.response(client, self.path(uuid4()) + "?after=4", 404),
                self.response(client, self.path() + "?after=4", 404, headers=self.headers(foreign=True)),
            )
            safe = [{key: value for key, value in result.json().items() if key != "request_id"}
                    for result in responses]
            self.assertTrue(all(body == safe[0] for body in safe))
            self.assertEqual(safe[0]["code"], "not_found")
            self.assertEqual(safe[0]["message"], "Resource not found")
            unauthenticated = self.response(client, self.path(), 401, headers={})
            self.assertEqual(unauthenticated.headers["www-authenticate"], "Bearer")
        self.assertEqual(self.checkpoint(), before, "Denied HTTP export changed retained rows/checkpoint")

    def test_03_real_authorized_watermark_conflict_distinct_from_denial_and_read_fault(self):
        before = self.checkpoint()
        fault_count = 0
        def fault(connection, cursor, statement, parameters, context, many):
            nonlocal fault_count
            if "LEFT JOIN LATERAL" in statement and "FROM run_events" in statement:
                fault_count += 1
                raise RuntimeError("PRIVATE_SYNTHETIC_READ_FAULT")
        with self.client() as client:
            # The stored watermark is four, so the real authorized storage page
            # (not a mocked binder) conclusively rejects cursor four as ahead.
            ahead = self.response(client, self.path() + "?after=4", 409)
            self.assertEqual(ahead.json()["code"], "event_cursor_ahead")
            denied = self.response(client, self.path(self.foreign_run) + "?after=4", 404)
            self.assertEqual(denied.json()["code"], "not_found")
            event.listen(self.engine, "before_cursor_execute", fault)
            try:
                failed = self.response(client, self.path(), 503)
                self.assertEqual(failed.json()["code"], "report_unavailable")
                self.assertEqual(fault_count, 1, "The guarded metadata page fault was not exercised")
            finally:
                event.remove(self.engine, "before_cursor_execute", fault)
            # Removing the scoped test-only read fault restores a real successful
            # export on the same owned engine without product-source changes.
            self.response(client, self.path() + "?after=3", 200)
        self.assertEqual(self.checkpoint(), before, "Cursor/error HTTP proof changed rows/checkpoint")

"""Synthetic counters and in-process ASGI requests only. No profile, database or service."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import UUID

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from fastapi.responses import JSONResponse

from services.api.errors import Problem
from services.api.workbench import access, diagnostics as ops

NOW = datetime(2026, 12, 26, 11, tzinfo=timezone.utc)
SCOPE = access.Scope(UUID(int=1), UUID(int=2), UUID(int=3))
PROOF = dict(status="verified", verified=True, sha256="c" * 64,
             verified_at=(NOW - timedelta(hours=25)).isoformat())


def confirmed(preview):
    return ops.Confirm(nonce=preview.nonce, sha256=preview.sha256)


def noop():
    pass


class Metrics(TestCase):
    def test_allowlist_dates_and_private_receipt(self):
        self.assertEqual(ops._backup(lambda: PROOF, NOW),
                         dict(verified_at=PROOF["verified_at"], age_hours=25))
        for when in (None, "secret", "2026-12-26X10:20:22+00:00", "2026-02-30T00:00:00Z",
                     "2026-12-26T10:21:33", "2026-12-26T12:00:00Z", "2026-12-26T10:00:00+02:00"):
            self.assertIsNone(ops._backup(lambda: dict(PROOF, verified_at=when), NOW))
            self.assertIsNone(ops._date(when, NOW))
        self.assertIsNone(ops._backup(lambda: dict(PROOF, verified=1), NOW))
        self.assertIsNone(ops._backup(Mock(side_effect=ValueError("private")), NOW))

    def test_forecast_and_resource_failures_are_unknown(self):
        for free, count in ((0, 0), (255, 0), (256, 0), (383, 0), (384, 1), (512, 2)):
            with patch.object(ops, "disk_usage", return_value=SimpleNamespace(free=free * ops.MIB, used=ops.MIB)):
                self.assertEqual(ops._storage(None)["remaining_samples"], count)
        with patch.object(ops, "disk_usage", side_effect=OSError("private")), patch.object(ops, "_now", return_value=NOW):
            engine = Mock(side_effect=ops.SQLAlchemyError("private"))
            result = ops._sample(engine, None, SCOPE, Mock(side_effect=ValueError("private")), "private")
            report = ops._Desk().report("owner", result)
        self.assertTrue(all(report[k] is None for k in ("storage", "backup", "queues", "last_clean_stop")))
        self.assertFalse(report["ai_enabled"] or report["telemetry_enabled"])
        self.assertNotIn("private", json.dumps(report))
        self.assertEqual([item["code"] for item in report["events"]],
                         ["checked", "storage_unknown", "backup_unverified", "queues_unknown"])

    def test_queue_bound_and_workspace_change(self):
        from unittest.mock import MagicMock
        engine = MagicMock()
        conn = engine.return_value.begin.return_value.__enter__.return_value
        row = conn.execute.return_value.one.return_value
        row.planned, row.active, row.cleanup = 9997, 2, 1
        with patch.object(access, "current", return_value=SCOPE):
            self.assertEqual(ops._queues(engine, SCOPE), dict(planned=9997, active=2, cleanup=1, capped=True))
            row.cleanup = "private"
            self.assertIsNone(ops._queues(engine, SCOPE))
        with patch.object(access, "current", return_value=None), self.assertRaises(Problem):
            ops._queues(engine, SCOPE)


class Approvals(TestCase):
    def setUp(self):
        self.desk = ops._Desk()
        self.report = dict(storage=None, backup=None, queues=None)

    def ticket(self, actor="owner"):
        return self.desk.preview(actor, "preview", self.report)

    def consume(self, preview, actor="owner", key="release", verify=noop):
        return self.desk.consume(actor, key, confirmed(preview), verify)

    def test_session_binding_replacement_digest_fresh_key_and_replay(self):
        old, current = self.ticket(), self.ticket()
        with self.assertRaises(Problem):
            self.consume(old)
        with self.assertRaises(Problem):
            self.consume(current, actor="other")
        self.assertEqual(self.consume(current), current.content.encode())
        with self.assertRaises(Problem):
            self.consume(current)
        with self.assertRaises(Problem):
            self.consume(self.ticket(), key="preview")
        ticket = self.ticket()
        with self.assertRaises(Problem):
            self.desk.consume("owner", "release", ops.Confirm(nonce=ticket.nonce, sha256="0" * 64), noop)
        with self.assertRaises(Problem):
            self.consume(ticket)

    def test_expiry_rollback_and_revocation_before_release(self):
        with patch.object(ops, "_now", return_value=NOW) as clock, patch.object(ops.time, "monotonic", return_value=0) as timer:
            ticket = self.ticket()
            clock.return_value = NOW - timedelta(seconds=1)
            with self.assertRaises(Problem):
                self.consume(ticket)
            clock.return_value = NOW
            ticket = self.ticket()
            timer.return_value = ops.TTL
            with self.assertRaises(Problem):
                self.consume(ticket)
            ticket = self.ticket()
            with self.assertRaises(Problem):
                self.consume(ticket, verify=lambda: setattr(clock, "return_value", NOW + timedelta(seconds=ops.TTL)))
        ticket = self.ticket()
        with self.assertRaises(Problem):
            self.consume(ticket, verify=access.deny)
        with self.assertRaises(Problem):
            self.consume(ticket)

    def test_concurrent_approval_exactly_one_delivery(self):
        ticket = self.ticket()

        def attempt(key):
            try:
                self.consume(ticket, key=key)
                return 1
            except Problem:
                return 0

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(attempt, ("first", "second"))), 1)

    def test_bounded_session_events_and_preview_storage(self):
        for i in range(70):
            self.ticket(str(i))
        self.assertEqual(len(self.desk.tickets), 16)
        report = self.desk.report("new", self.report)
        self.assertNotIn("preview_prepared", str(report))
        for _ in range(9):
            report = self.desk.report("new", self.report)
        self.assertEqual(len(report["events"]), 12)
        self.assertEqual(len(self.desk.events), 64)
        with self.assertRaises(ValueError):
            self.desk._record("new", "private")
        with self.assertRaises(Problem):
            self.desk.preview("owner", "key", {"bad": "x" * ops.MAX_BYTES})


class Routes(TestCase):
    def setUp(self):
        app = FastAPI()
        self.verify = Mock()
        self.scope = SCOPE

        def paired(request: Request):
            request.state.check_defense_owner = self.verify
            request.state.workspace = self.scope
            return SimpleNamespace(principal_id=SCOPE.owner)

        @app.exception_handler(Problem)
        async def problem(request, exc):
            return JSONResponse(status_code=exc.status, content={"code": exc.code})

        ops.mount(app, Mock(), None, paired, lambda: PROOF, NOW.isoformat())
        for target, name, value in ((access, "validate", None), (ops, "_now", NOW),
                                    (ops, "_queues", None), (ops, "_storage", None)):
            self.enterContext(patch.object(target, name, return_value=value))
        self.client = self.enterContext(TestClient(app))
        self.headers = {"x-omniforge-owner-binding": "a" * 64, "Idempotency-Key": "preview"}
        self.base = "/api/v1/workbench/"
        self.preview = self.base + "support-bundle/preview"
        self.release = self.base + "support-bundle/download"

    def test_release_projection(self):
        route = self.base + "release"
        response = self.client.get(route, headers=self.headers)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.json()["free_bytes"])
        self.assertIsNone(response.json()["counts"])
        self.assertNotIn(PROOF["sha256"], response.text)
        self.assertEqual(response.json()["verified_backup"], PROOF["verified_at"])
        self.assertEqual(self.client.get(route + "?target=another", headers=self.headers).status_code, 422)
        self.assertEqual(self.client.get(route).status_code, 403)
        self.verify.side_effect = [None, Problem(403, "revoked", "forbidden", "revoked")]
        self.assertEqual(self.client.get(route, headers=self.headers).status_code, 403)

    def test_exact_preview_and_no_owner_or_archive_identifiers(self):
        data = self.client.get(self.base + "diagnostics", headers=self.headers).json()
        self.assertEqual(data["last_clean_stop"], NOW.isoformat())
        preview = self.client.post(self.preview, json={}, headers=self.headers).json()
        self.assertLessEqual(preview["bytes"], ops.MAX_BYTES)
        raw = preview["content"].encode()
        self.assertEqual(preview["bytes"], len(raw))
        self.assertEqual(sha256(raw).hexdigest(), preview["sha256"])
        for secret in (str(SCOPE.owner), str(SCOPE.id), "a" * 64, PROOF["sha256"], preview["nonce"]):
            self.assertNotIn(secret, preview["content"])
        payload = {k: preview[k] for k in ("nonce", "sha256")}
        headers = {**self.headers, "Idempotency-Key": "confirm"}
        self.scope = access.Scope(SCOPE.id, SCOPE.owner, UUID(int=5))
        self.assertEqual(self.client.post(self.release, json=payload, headers=headers).status_code, 409)
        self.scope = SCOPE
        response = self.client.post(self.release, json=payload, headers=headers)
        self.assertEqual(response.content, raw)
        self.assertIn("no-store", response.headers["cache-control"])
        self.assertEqual(self.client.post(self.release, json=payload, headers=headers).status_code, 409)
        self.assertGreaterEqual(self.verify.call_count, 8)

    def test_no_queries_unbounded_or_unapproved_fields(self):
        self.assertEqual(self.client.get(self.base + "diagnostics").status_code, 403)
        self.assertEqual(self.client.get(self.base + "diagnostics?x=1", headers=self.headers).status_code, 422)
        self.assertEqual(self.client.post(self.preview, headers=self.headers, json={"url": "private"}).status_code, 422)
        self.assertEqual(self.client.post(self.preview, headers=self.headers, json={"x": "x" * 513}).status_code, 413)
        self.assertEqual(self.client.post(self.release, headers=self.headers, json={}).status_code, 422)

    def test_last_authorization_refusal_releases_no_content_and_burns_approval(self):
        preview = self.client.post(self.preview, json={}, headers=self.headers).json()
        payload = {k: preview[k] for k in ("nonce", "sha256")}
        headers = {**self.headers, "Idempotency-Key": "confirm"}
        # Admission and preflight pass, then the session retires inside consume().
        self.verify.side_effect = [None, None, Problem(403, "revoked", "forbidden", "private fixture")]
        denied = self.client.post(self.release, headers=headers, json=payload)
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(denied.json(), {"code": "revoked"})
        self.assertNotIn("content-disposition", denied.headers)
        self.verify.side_effect = None
        self.assertEqual(self.client.post(self.release, headers=headers, json=payload).status_code, 409)
        later = self.client.post(self.preview, json={}, headers=self.headers).json()
        self.assertNotIn("download_released", later["content"])
        self.assertNotIn("private fixture", later["content"])
        self.assertNotEqual(later["nonce"], preview["nonce"])

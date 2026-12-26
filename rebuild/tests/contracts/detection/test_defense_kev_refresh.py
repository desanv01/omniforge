"""In-memory KEV catalog, scripted SQL and the shipped operation state machine."""
from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import UUID

from services.api.defense import inbox, intel, kev_refresh as refresh, lifecycle, store
from services.api.defense.contracts import Origin
from services.api.defense.engine_inputs import EngineError, encoded
from services.api.errors import Problem
from test_defense_intel import FIRST, SECOND, advisory, catalog
from test_defense_lifecycle import Rows as QueueRows, Script, ScriptedLog, confirmation


class Rows(QueueRows):
    def all(self):
        return list(self)

    def one(self):
        assert len(self) == 1
        return self[0]


class Queries(Script):
    def __init__(self):
        super().__init__()
        self.entries = {}

    def execute(self, statement, params=None):
        q = " ".join(str(statement).split())
        p = params or {}
        if q.startswith("SELECT id,series_id"):
            assert "kind='intel_kev'" in q and "owner_id=:owner" in q and "case_id=:case" in q
            return Rows(row for row in self.entries.values() if row["case_id"] == p["case"]
                        and row["owner_id"] == p["owner"] and row["kind"] == "intel_kev")
        if q.startswith("SELECT * FROM defense_entries"):
            return Rows(row for row in self.entries.values() if row["case_id"] == p["case"]
                        and row["owner_id"] == p["owner"] and row["id"] == p["id"])
        if q.startswith("SELECT count(*),coalesce"):
            return Rows([(len(self.entries), sum(len(row["body"]) for row in self.entries.values()))])
        if q.startswith("SELECT max(created_at)"):
            return Rows([max((row["created_at"] for row in self.entries.values()
                              if row["case_id"] == p["case"] and row["owner_id"] == p["owner"]
                              and row["kind"] in inbox.KINDS), default=None)])
        if q.startswith("INSERT INTO defense_entries"):
            self.entries[p["id"]] = dict(p)
            return Rows()
        if q.startswith("SELECT o.id AS active_id"):
            return Rows(dict(active_id=op["id"]) for op in self.operations.values()
                        if op["case_id"] == p["case"] and op["owner_id"] == p["owner"]
                        and op["action"] == p["action"] and op["state"] in {
                            "previewed", "awaiting_confirmation", "reserved", "running",
                            "stopping", "staged", "unknown"}
                        and self.events[op["id"]][-1]["phase"] != "abandoned")
        if q.startswith("SELECT o.id, e.created_at"):
            result = [dict(id=op["id"], created_at=event["created_at"]) for op in self.operations.values()
                      if op["case_id"] == p["case"] and op["owner_id"] == p["owner"] and op["action"] == p["action"]
                      for event in self.events[op["id"]] if event["phase"] == p["phase"]]
            return Rows(result[-1:])
        return super().execute(statement, params)


class Log(ScriptedLog):
    read = store.Log.read

    def __init__(self):
        super().__init__()
        self.conn = Queries()
        self.files = {}

    def origin(self, pin, *, limit):
        if limit != intel.MAX_BYTES or pin not in self.files:
            store.stale()
        return self.files[pin]


def mirror(raw, **changes):
    return refresh.ScriptedMirror(replace(refresh.Reply(200, raw, len(raw)), **changes))


class RefreshTests(TestCase):
    def setUp(self):
        self.log = Log()
        self.conn = self.log.conn
        self.count = 0

    def reserve(self):
        self.count += 1
        self.conn.now += timedelta(seconds=1)
        self.saved = refresh.cursor(self.log)
        self.plan = refresh.preview(self.saved, scripted=True)
        pending = lifecycle.preview(self.log, str(self.count), self.plan.draft)
        self.reserved = lifecycle.reserve(self.log, pending.id, pending.generation, self.plan.draft,
                                          approval=confirmation(pending))

    def perform(self, port, **kwargs):
        def claim(draft):
            self.assertEqual(draft, refresh.preview(refresh.cursor(self.log), scripted=True).draft)
            return lifecycle.claim(self.log, self.reserved.id, self.reserved.generation, draft)

        def current(status):
            fresh = refresh.preview(refresh.cursor(self.log), scripted=True).draft
            return lifecycle.check_running(self.log, status.id, status.generation, fresh)
        params = dict(claim=claim, current=current, transport=port, now=lambda: self.conn.now, clock=lambda: 1)
        params.update(kwargs)
        return refresh.perform(self.saved, self.plan, **params)

    def prepare(self, doc):
        self.reserve()
        self.port = mirror(encoded(doc))
        capture = self.perform(self.port)
        self.pin = None
        if not capture.duplicate:
            self.pin = Origin(association_id=UUID(int=self.count + 500), association_revision=1,
                              sha256=capture.sha256)
        return refresh.validate(self.saved, capture, self.pin)

    def stage(self, prepared):
        capture = prepared.capture
        if self.pin:
            self.log.files[self.pin] = capture.original
        lifecycle.check_running(self.log, capture.operation_id, capture.generation, capture.draft)
        return lifecycle.stage(self.log, capture.operation_id, capture.generation, capture.draft,
                               prepared.result_sha256)

    def publish(self, doc):
        prepared = self.prepare(doc)
        staged = self.stage(prepared)
        key = refresh.append(self.log, prepared)
        completed = lifecycle.commit(self.log, staged.id, staged.generation, staged.draft, key)
        self.assertEqual(lifecycle.release(self.log, staged.id, staged.draft), completed)
        with self.assertRaises(Problem):
            refresh.append(self.log, prepared)
        return completed, self.log.read(key)[1]

    def test_frozen_get_disclosure_duplicate_activity_and_inbox_replay(self):
        self.assertIsNone(refresh.activity(self.log).last_attempt_id)
        first, body = self.publish(catalog(advisory()))
        self.assertFalse(self.plan.disclosure.qualified)
        self.assertEqual(self.plan.draft.action, "kev_refresh")
        self.assertIsNone(self.plan.draft.credential_generation)
        self.assertEqual(self.port.requests, [
            ("GET", "raw.githubusercontent.com", "/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
             25 << 20)])
        another, same = self.publish(catalog(advisory()))
        self.assertEqual(body, same)
        self.assertEqual((len(self.log.files), len(self.conn.entries)), (1, 1))
        self.assertNotEqual(first.id, another.id)
        self.assertEqual(first.entry_id, another.entry_id)
        history = refresh.activity(self.log)
        self.assertEqual(history.last_attempt_id, another.id)
        self.assertEqual(history.last_success_id, another.id)
        self.assertEqual(history.last_entry_id, first.entry_id)
        inbox.validate_history([self.log.read(first.entry_id)], self.log.files.__getitem__)

    def test_correction_withdrawal_reappearance(self):
        self.publish(catalog(advisory()))
        _, updated = self.publish(catalog(advisory(shortDescription="New evidence"), revision=2))
        _, withdrawn = self.publish(catalog(advisory(SECOND), revision=3))
        _, reappeared = self.publish(catalog(advisory(), revision=4))
        for body, action, revision in ((updated, "updated", 2), (withdrawn, "withdrawn", 3),
                                       (reappeared, "reappeared", 4)):
            self.assertEqual(body["changes"][action], [FIRST])
            self.assertEqual(body["heads"][FIRST][:2], [revision, action == "withdrawn"])
        inbox.validate_history([self.log.read(key) for key in self.conn.entries], self.log.files.__getitem__)

    def test_offline_no_claim_and_no_live_transport(self):
        self.reserve()
        for port in (None, Mock()):
            claim = Mock()
            with self.assertRaisesRegex(EngineError, "kev_refresh_offline"):
                self.perform(port, claim=claim)
            claim.assert_not_called()
        self.assertIsNone(refresh.activity(self.log).last_attempted_at)
        self.assertEqual(lifecycle.status(self.log, self.reserved.id), self.reserved)

    def test_failure_stale_partial_throttled_keep_the_previous_catalog(self):
        first, _ = self.publish(catalog(advisory()))
        before = refresh.activity(self.log)
        good = refresh.cursor(self.log)
        raw = encoded(catalog(advisory(), revision=2))
        for transport, code in ((mirror(raw, status=429), "kev_refresh_throttled"),
                                (mirror(raw, status=500), "kev_refresh_failed"),
                                (mirror(raw, complete=False), "kev_refresh_incomplete"),
                                (mirror(raw, content_length=1), "kev_refresh_incomplete"),
                                (mirror(raw, host="other.invalid"), "kev_refresh_refused"),
                                (mirror(raw, path="/different"), "kev_refresh_refused"),
                                (mirror(raw, verified_tls=False), "kev_refresh_refused"),
                                (mirror(raw, redirected=True), "kev_refresh_refused"),
                                (mirror(raw, content_length=intel.MAX_BYTES + 1), "kev_refresh_too_large"),
                                (mirror(raw[:-1]), "invalid_intel_json"),
                                (mirror(encoded(catalog(advisory(SECOND)))), "stale_intel")):
            self.reserve()
            with self.assertRaisesRegex(EngineError, code):
                self.perform(transport)
            self.assertEqual(len(transport.requests), 1)
            running = lifecycle.status(self.log, self.reserved.id)
            unknown = lifecycle.fail(self.log, running.id, running.generation)
            with self.assertRaises(Problem):
                lifecycle.preview(self.log, "overlap", running.draft)
            activity = refresh.activity(self.log)
            self.assertEqual(activity.last_success_id, first.id)
            self.assertEqual(activity.last_successful_at, before.last_successful_at)
            self.assertGreater(activity.last_attempted_at, activity.last_successful_at)
            self.assertEqual(activity.last_attempt_state, "unknown")
            lifecycle.abandon(self.log, unknown.id, unknown.generation)
            self.assertEqual(refresh.cursor(self.log), good)

    def test_approval_reuse_expiry_and_lost_authority(self):
        self.reserve()
        raw = encoded(catalog(advisory()))
        port = mirror(raw)
        with self.assertRaises(Problem):
            self.perform(port, now=lambda: self.reserved.expires_at)
        self.assertFalse(port.requests)
        with self.assertRaises(Problem):
            self.perform(port)
        self.assertFalse(port.requests)
        running = lifecycle.status(self.log, self.reserved.id)
        unknown = lifecycle.recover(self.log, running.id, running.generation)
        lifecycle.abandon(self.log, unknown.id, unknown.generation)
        self.reserve()

        def drop(status):
            if port.requests:
                self.log.session.binding = "9" * 64
            return lifecycle.check_running(self.log, status.id, status.generation, status.draft)

        with self.assertRaises(Problem):
            self.perform(port, current=drop)
        self.assertEqual(len(port.requests), 1)
        self.assertFalse(self.conn.entries)

    def test_append_demands_exact_staged_attempt_revision_and_published_bytes(self):
        prepared = self.prepare(catalog(advisory()))
        with self.assertRaises(Problem):
            refresh.append(self.log, prepared)
        self.stage(prepared)
        with self.assertRaises(Problem):
            refresh.append(self.log, replace(prepared, capture=replace(prepared.capture, attempt_id=UUID(int=8))))
        self.log.case_revision += 1
        with self.assertRaises(Problem):
            refresh.append(self.log, prepared)
        self.log.case_revision -= 1
        self.log.files[self.pin] = b"replaced"
        with self.assertRaises(Problem):
            refresh.append(self.log, prepared)
        self.assertFalse(self.conn.entries)

    def test_competing_saved_file_import_does_not_move_the_approved_cursor(self):
        prepared = self.prepare(catalog(advisory()))
        self.stage(prepared)
        # Synthetic same-case saved-file import wins before the append.
        raw = encoded(catalog(advisory(SECOND)))
        other = self.pin.model_copy(update={"association_id": UUID(int=420), "sha256": sha256(raw).hexdigest()})
        self.log.files[other] = raw
        body = intel.compact(intel.snapshot(raw, kind="kev", origin=other.model_dump(mode="json"),
                                           retrieved_at=store.timestamp(self.conn.now)))
        key = self.log.append("intel_kev", "Saved KEV catalog", body)
        with self.assertRaises(Problem):
            refresh.append(self.log, prepared)
        self.assertEqual(refresh.cursor(self.log).current_id, key)

    def test_publication_refuses_clock_regression_or_expiry_before_commit(self):
        prepared = self.prepare(catalog(advisory()))
        staged = self.stage(prepared)
        with patch.object(lifecycle, "_now", side_effect=[self.conn.now, staged.expires_at]):
            with self.assertRaises(Problem) as expired:
                refresh.append(self.log, prepared)
        self.assertEqual(expired.exception.code, "defense_stale")
        # Simulate the controller rolling back its uncommitted append.
        self.conn.entries.clear()
        prior = self.log.append("intel_review", "Synthetic review", {"fixture": True})
        with patch.object(store, "datetime") as wall:
            wall.now.return_value = self.conn.entries[prior]["created_at"] - timedelta(seconds=1)
            with self.assertRaises(Problem) as regressed:
                refresh.append(self.log, prepared)
        self.assertEqual(regressed.exception.code, "defense_stale")
        self.assertIsNone(refresh.activity(self.log).last_success_id)

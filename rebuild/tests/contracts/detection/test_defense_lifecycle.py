"""Scripted SQL boundary, real Log operation/finish, no server or connector."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from types import SimpleNamespace
from unittest import TestCase
from uuid import UUID

from pydantic import ValidationError

from services.api.defense import comparisons, contracts, engine, lifecycle as api
from services.api.defense.engine_inputs import digest, encoded
from services.api.defense.store import Log, stale, unavailable
from services.api.errors import Problem


class Rows(list):
    def mappings(self):
        return self

    def one_or_none(self):
        assert len(self) <= 1
        return self[0] if self else None

    scalar_one_or_none = one_or_none

    def scalar_one(self):
        assert len(self) == 1
        return self[0]


class Script:
    def __init__(self):
        self.now = datetime(2026, 12, 26, tzinfo=timezone.utc)
        self.operations, self.events = {}, {}
        self.reject_cas = False

    def execute(self, statement, params=None):
        q = " ".join(str(statement).split())
        p = params or {}
        if q == "SELECT clock_timestamp()":
            return Rows([self.now])
        if q == ("SELECT * FROM defense_entries WHERE case_id=:case AND owner_id=:owner "
                 "AND kind='source_window' ORDER BY id LIMIT 513 FOR SHARE"):
            # These local reruns have ordinary attachments and no projections.
            assert p == {"case": UUID(int=1), "owner": UUID(int=2)}
            return Rows()
        if q.startswith("SELECT count(*)"):
            return Rows([len(self.operations)])
        if q.startswith("INSERT INTO defense_operations"):
            self.operations[p["id"]] = dict(id=p["id"], case_id=p["case"], owner_id=p["owner"],
                entry_id=p["entry"], state=p["state"], action=p["action"], request_digest=p["digest"],
                key_hash=p["key"], scope=p["scope"], generation=1, updated_at=self.now)
            self.events[p["id"]] = []
            return Rows()
        if q.startswith("INSERT INTO defense_events"):
            events = self.events[p["id"]]
            sequence = p.get("generation", 1)
            assert sequence == len(events) + 1
            events.append(dict(sequence=sequence, phase=p["phase"], created_at=self.now))
            return Rows()
        if q.startswith("SELECT sequence"):
            if "ORDER BY sequence DESC" in q:
                return Rows(self.events[p["id"]][-1:])
            return Rows(self.events[p["id"]][:p["generation"]])
        same_case = [o for o in self.operations.values() if o["case_id"] == p["case"]]
        if q.startswith("SELECT o.id"):
            assert "e.phase='abandoned'" in q
            return Rows([o["id"] for o in same_case if o["action"] in p["actions"]
                         and (p["external"] or o["request_digest"] == p["digest"])
                         and o["state"] not in {"committed", "canceled", "failed", "blocked", "stale"}
                         and self.events[o["id"]][-1]["phase"] != "abandoned"][:1])
        owned = [o for o in same_case if o["owner_id"] == p["owner"]]
        if q.startswith("SELECT * FROM defense_operations"):
            if "key_hash" in q:
                return Rows(o.copy() for o in owned if o["key_hash"] == p["key"] and o["action"] == p["action"])
            if "LIMIT" in q:
                return Rows([o.copy() for o in reversed(owned) if o["action"] in p["actions"]][:p["limit"]])
            return Rows(o.copy() for o in owned if o["id"] == p["id"])
        if q.startswith("UPDATE defense_operations"):
            assert "generation=:expected AND state=:prior AND scope=:old_scope RETURNING *" in q
            for o in owned:
                if (not self.reject_cas and o["id"] == p["id"] and o["action"] == p["action"]
                        and o["generation"] == p["expected"] and o["state"] == p["prior"]
                        and o["scope"] == p["old_scope"]):
                    o.update(scope=p["scope"], entry_id=p["entry"], generation=p["expected"] + 1,
                             state=p["state"], updated_at=self.now)
                    return Rows([o.copy()])
            return Rows()
        raise AssertionError(q)


class ScriptedLog(Log):
    def __init__(self):
        session = SimpleNamespace(case_id=UUID(int=1), principal=SimpleNamespace(principal_id=UUID(int=2)),
                                  binding="e" * 64)
        super().__init__(Script(), session, 5, True)
        self.entries = {}
        self.raw = encoded({"event_id": "E1", "label": "benign", "fields": {"action": "open"}})

    def origin(self, pin, *, limit):
        if (len(self.raw) > limit or pin.association_id != UUID(int=3)
                or pin.association_revision != 1 or pin.sha256 != sha256(self.raw).hexdigest()):
            stale()
        return self.raw

    def comparison(self, parent=None):
        rule = dict(name="Open", any=[{"all": [dict(field="action", op="equals", value="open",
                                                     case_sensitive=True)]}])
        selection = contracts.Selection(association_id=UUID(int=3), association_revision=1,
            sha256=sha256(self.raw).hexdigest(), title="Local", baseline=contracts.Rule.model_validate(rule),
            candidate=contracts.Rule.model_validate(rule))
        result = engine.compare(self.raw, rule, rule, options={"format": "jsonl", "field_map": {}})
        body = dict(selection=selection.model_dump(mode="json", exclude_none=True), result=result,
                    digest=comparisons._content(selection, result), prior_exposure=parent is not None)
        key = UUID(int=100 + len(self.entries))
        row = dict(id=key, kind="comparison", parent_id=parent, created_at=self.conn.now,
                   title=selection.title, restored=False)
        self.entries[key] = row, body
        return key

    def read(self, key):
        if key not in self.entries:
            unavailable()
        return self.entries[key]

    def series(self, key):
        return [self.read(key)]


def external(action="splunk_read", **changes):
    return api.Draft(**{**dict(action=action, case_revision=5, request_sha256="a" * 64,
        source_sha256="b" * 64, disclosure_sha256="c" * 64,
        credential_generation=None if action == "kev_refresh" else 2), **changes})


def confirmation(preview):
    return api.Approval(digest=preview.approval_digest, confirm=True)


class LifecycleTests(TestCase):
    def setUp(self):
        self.log = ScriptedLog()

    def reserved(self, draft=None):
        p = api.preview(self.log, "key", draft or external())
        return api.reserve(self.log, p.id, p.generation, p.draft, approval=confirmation(p) if p.external else None)

    def running(self, draft=None):
        r = self.reserved(draft)
        return api.claim(self.log, r.id, r.generation, r.draft)

    def test_approval_not_transferable_no_session_material(self):
        log = self.log
        p = api.preview(log, "x", external())
        self.assertEqual((p.state, p.generation), ("awaiting_confirmation", 2))
        self.assertEqual(p, api.preview(log, "x", p.draft))
        self.assertNotIn(log.session.binding.encode(), log.conn.operations[p.id]["scope"])
        self.assertNotIn("authority_pin", p.model_dump_json())
        for other in (external(source_revision=1), external(credential_generation=3),
                      external(disclosure_sha256="d" * 64), external("splunk_check")):
            with self.assertRaises(Problem):
                api.reserve(log, p.id, 2, other, approval=confirmation(p))
        with self.assertRaises(Problem):
            api.preview(log, "x", external(credential_generation=3))
        with self.assertRaises(Problem):
            api.reserve(log, p.id, 2, p.draft)
        with self.assertRaises(ValidationError):
            api.Approval(digest=p.approval_digest, confirm=1)
        log.session.binding = "f" * 64
        self.assertIsNone(api.status(log, p.id).approval_digest)
        with self.assertRaises(Problem):
            api.reserve(log, p.id, 2, p.draft, approval=confirmation(p))
        self.assertEqual(api.recover(log, p.id, 2).state, "stale")
        new = api.preview(log, "y", p.draft)
        self.assertNotEqual(new.approval_digest, p.approval_digest)
        with self.assertRaises(Problem):
            api.reserve(log, new.id, 2, p.draft, approval=confirmation(p))

    def test_one_external_slot_no_automatic_resend_after_unknown(self):
        log = self.log
        run = self.running()
        self.assertTrue(run.outstanding)
        for draft in (external(), external("kev_refresh"), external("splunk_check")):
            with self.assertRaises(Problem):
                api.preview(log, "new", draft)
        self.assertEqual(api.check_running(log, run.id, run.generation, run.draft), run)
        for gen in (3, 4, None):
            with self.assertRaises(Problem):
                api.claim(log, run.id, gen, run.draft)
        unknown = api.recover(log, run.id, run.generation)
        self.assertEqual(unknown.state, "unknown")
        self.assertEqual(api.preview(log, "key", run.draft), unknown)
        with self.assertRaises(Problem):
            api.preview(log, "new", external())
        with self.assertRaises(Problem):
            api.resume(log, run.id, unknown.generation, run.draft)
        abandoned = api.abandon(log, run.id, unknown.generation)
        self.assertTrue(abandoned.outstanding and abandoned.abandoned and abandoned.state == "unknown")
        new = api.preview(log, "new", external())
        self.assertEqual(new.state, "awaiting_confirmation")
        self.assertNotEqual(new.attempt_id, run.attempt_id)
        self.assertEqual(api.listing(log, 1), [new])
        self.assertEqual([e.phase for e in api.history(log, run.id)],
                         ["previewed", "awaiting_confirmation", "reserved", "running", "unknown", "abandoned"])

    def test_expiry_at_reservation_claim_and_dispatch_boundary(self):
        for phase in ("reserve", "claim", "dispatch"):
            log = ScriptedLog()
            p = api.preview(log, "ttl", external("kev_refresh"))
            if phase != "reserve":
                api.reserve(log, p.id, 2, p.draft, approval=confirmation(p))
            if phase == "dispatch":
                api.claim(log, p.id, 3, p.draft)
            log.conn.now = p.expires_at
            with self.assertRaises(Problem):
                if phase == "reserve":
                    api.reserve(log, p.id, 2, p.draft, approval=confirmation(p))
                elif phase == "claim":
                    api.claim(log, p.id, 3, p.draft)
                else:
                    api.check_running(log, p.id, 4, p.draft)

    def test_rollback_clock_session_loss_and_cas_fence(self):
        log = self.log
        r = self.reserved()
        log.conn.now -= timedelta(microseconds=1)
        with self.assertRaises(Problem):
            api.claim(log, r.id, r.generation, r.draft)
        log.conn.now += timedelta(seconds=1)
        log.conn.reject_cas = True
        with self.assertRaises(Problem):
            api.claim(log, r.id, r.generation, r.draft)
        self.assertEqual(len(api.history(log, r.id)), 3)
        log.conn.reject_cas = False
        log.session.binding = "1" * 64
        with self.assertRaises(Problem):
            api.claim(log, r.id, r.generation, r.draft)
        self.assertEqual(api.stop(log, r.id, r.generation).state, "canceled")

    def test_worker_cancel_and_late_publication(self):
        log = self.log
        run = self.running(external("splunk_check"))
        stop = api.stop(log, run.id, run.generation)
        self.assertEqual((stop.state, stop.outstanding), ("stopping", True))
        with self.assertRaises(Problem):
            api.check_running(log, run.id, run.generation, run.draft)
        with self.assertRaises(Problem):
            api.stage(log, run.id, run.generation, run.draft, "1" * 64)
        self.assertEqual(api.fail(log, run.id, stop.generation).state, "unknown")

    def test_receipt_reconciliation_release_and_authority(self):
        log = self.log
        run = self.running(external("kev_refresh"))
        receipt = {"attempt_id": str(run.attempt_id), "rows": 4}
        staged = api.stage(log, run.id, 4, run.draft, digest(receipt))
        self.assertFalse(staged.outstanding)
        entry = UUID(int=11)
        log.entries[entry] = {}, {"rows": 4}
        with self.assertRaises(Problem):
            api.commit(log, run.id, 5, run.draft, entry)
        log.entries[entry] = {}, receipt
        done = api.commit(log, run.id, 5, run.draft, entry)
        self.assertEqual(done.state, "committed")
        self.assertEqual(api.release(log, run.id, run.draft), done)
        self.assertEqual(api.preview(log, "key", run.draft), done)
        with self.assertRaises(Problem):
            api.commit(log, run.id, 5, run.draft, entry)
        receipt["rows"] += 1
        with self.assertRaises(Problem):
            api.release(log, run.id, run.draft)

    def test_changed_session_cannot_stage_or_publish(self):
        for settled in (False, True):
            self.log = log = ScriptedLog()
            run = self.running()
            if settled:
                run = api.stage(log, run.id, 4, run.draft, "2" * 64)
            log.session.binding = "4" * 64
            with self.assertRaises(Problem):
                if settled:
                    api.commit(log, run.id, 5, run.draft, UUID(int=5))
                else:
                    api.stage(log, run.id, 4, run.draft, "2" * 64)
            state = api.recover(log, run.id, run.generation)
            self.assertEqual((state.state, state.outstanding), ("unknown", not settled))

    def test_saved_comparison_recovered_from_verified_inputs(self):
        log = self.log
        saved = log.comparison()
        draft = api.comparison_draft(log, saved)
        run = self.running(draft)
        with self.assertRaises(Problem):
            api.preview(log, "other", draft)
        seal = log.entries[saved][1]["result"]["result_sha256"]
        staged = api.stage(log, run.id, run.generation, draft, seal)
        paused = api.recover(log, run.id, staged.generation)
        self.assertEqual(paused.state, "paused")
        log.session.binding = "f" * 64
        resumed = api.resume(log, run.id, paused.generation, draft)
        self.assertNotEqual(resumed.attempt_id, run.attempt_id)
        self.assertTrue(resumed.current_session)
        restarted = api.claim(log, run.id, resumed.generation, draft)
        with self.assertRaises(Problem):
            api.stage(log, run.id, restarted.generation, draft, "1" * 64)
        staged = api.stage(log, run.id, restarted.generation, draft, seal)
        with self.assertRaises(Problem):
            api.commit(log, run.id, staged.generation, draft, saved)
        entry = log.comparison(saved)
        done = api.commit(log, run.id, staged.generation, draft, entry)
        self.assertEqual(api.release(log, run.id, draft), done)
        self.assertEqual([e.phase for e in api.history(log, run.id)],
                         ["previewed", "reserved", "running", "staged", "paused",
                          "reserved", "running", "staged", "committed"])
        log.raw += b" "
        with self.assertRaises(Problem):
            api.release(log, run.id, draft)

    def test_local_pause_revocation_and_stop(self):
        log = self.log
        draft = api.comparison_draft(log, log.comparison())
        r = self.reserved(draft)
        paused = api.pause(log, r.id, r.generation)
        log.case_revision += 1
        with self.assertRaises(Problem):
            api.resume(log, r.id, paused.generation, draft)
        log.case_revision -= 1
        resumed = api.resume(log, r.id, paused.generation, draft)
        running = api.claim(log, r.id, resumed.generation, draft)
        stopping = api.stop(log, r.id, running.generation)
        self.assertEqual(api.recover(log, r.id, stopping.generation).state, "canceled")

    def test_invalid_scope_owner_namespace_and_event_gap(self):
        log = self.log
        p = api.preview(log, "k", external())
        log.writable = False
        with self.assertRaises(RuntimeError):
            api.stop(log, p.id, 2)
        with self.assertRaises(Problem):
            api.listing(log, 101)
        log.session.principal.principal_id = UUID(int=30)
        self.assertEqual(api.listing(log), [])
        with self.assertRaises(Problem):
            api.status(log, p.id)
        log.session.principal.principal_id = UUID(int=2)
        log.conn.events[p.id].pop(0)
        with self.assertRaises(Problem):
            api.history(log, p.id)
        row = log.conn.operations[p.id]
        row["scope"] += b" "
        with self.assertRaises(Problem):
            api.status(log, p.id)
        row["action"] = "compare"
        with self.assertRaises(Problem):
            api.status(log, p.id)

    def test_no_second_send_on_stale_row_with_newer_event(self):
        log = self.log
        r = self.reserved()
        old = log.conn.operations[r.id].copy()
        run = api.claim(log, r.id, r.generation, r.draft)
        log.conn.operations[r.id] = old
        with self.assertRaises(Problem):
            api.claim(log, r.id, r.generation, r.draft)
        self.assertEqual(len(log.conn.events[r.id]), run.generation)

    def test_external_attachment_verified_each_time(self):
        log = self.log
        pin = contracts.Origin(association_id=UUID(int=3), association_revision=1,
                               sha256=sha256(log.raw).hexdigest())
        draft = external(origins=(pin,))
        r = self.reserved(draft)
        log.raw += b" "
        with self.assertRaises(Problem):
            api.claim(log, r.id, r.generation, r.draft)
        failed = api.fail(log, r.id, r.generation, reason="blocked")
        self.assertEqual((failed.state, failed.outstanding), ("blocked", False))

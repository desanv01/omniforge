"""In-memory owner, transaction, vault, source and mirror fixtures only."""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
from unittest import TestCase
from unittest.mock import patch

from pydantic import ValidationError

from services.api.defense import connected as api, inbox, research_routes, store
from services.api.defense.engine_inputs import EngineError, encoded
from services.api.errors import Problem
import test_defense_kev_refresh as feed
import test_defense_source_connector as splunk


class Queries(feed.Queries):
    revision = 5
    conflict = False

    def execute(self, statement, params=None):
        if str(statement).startswith("UPDATE cases SET revision=revision+1"):
            assert "WHERE id=:case AND revision=:expected RETURNING revision" in str(statement)
            assert params["case"].int == 1
            if self.conflict or self.revision != params["expected"]:
                return feed.Rows()
            self.revision += 1
            return feed.Rows([self.revision])
        return super().execute(statement, params)


class Log(feed.Log):
    def origin(self, pin, *, limit):
        raw = self.files.get(pin)
        if raw is None or len(raw) > limit or sha256(raw).hexdigest() != pin.sha256:
            store.stale()
        return raw


class Session:
    def __init__(self):
        self.log = Log()
        self.log.conn = self.conn = Queries()
        self.active = True
        self.can_write = True
        self.in_transaction = False
        self.lose_ack = False
        self.publications = []

    @contextmanager
    def transaction(self, *, write=False):
        if not self.active or write and not self.can_write:
            store.unavailable()
        assert not self.in_transaction
        self.in_transaction = True
        self.log.case_revision, self.log.writable = self.conn.revision, write
        snapshot = deepcopy((self.conn.operations, self.conn.events, self.conn.entries,
                             self.log.files, self.conn.revision))
        try:
            yield self.log
        except BaseException:
            (self.conn.operations, self.conn.events, self.conn.entries,
             self.log.files, self.conn.revision) = snapshot
            raise
        finally:
            self.in_transaction = False
        if self.lose_ack:
            self.lose_ack = False
            raise RuntimeError("private ack error")
        if not self.active:
            store.unavailable()

    def publish(self, log, raw, pin, name):
        assert self.in_transaction and log.writable and log is self.log
        assert pin not in log.files and pin.association_revision == 1
        assert pin.sha256 == sha256(raw).hexdigest()
        self.publications.append(name)
        log.files[pin] = raw


class Interrupted(BaseException):
    pass


class ConnectedTests(TestCase):
    def setUp(self):
        self.session = Session()
        self.conn = self.session.conn
        self.enterContext(patch("adapters.secrets.flash._present", return_value=True))
        self.keys = splunk.FixtureKeys()
        self.keys.change("enroll", hidden_input=lambda: splunk.SecretValue(splunk.TOKEN))
        self.port = splunk.Adapter()
        self.runtime = api.Runtime(binding=lambda: splunk.PROFILE, keys=self.keys, transport=self.port,
                                   publish=self.session.publish)
        self.i = 0
        for module in (api.source, api.kev):
            perform = module.perform

            def timed(*args, call=perform, **kwargs):
                self.assertFalse(self.session.in_transaction)
                return call(*args, **kwargs, now=lambda: self.conn.now)

            self.enterContext(patch.object(module, "perform", timed))

    def tearDown(self):
        self.assertFalse(self.session.in_transaction)
        self.assertFalse(self.keys._ports.locked)
        self.assertEqual(self.port.opens, self.port.closes)

    def prepare(self, action="splunk_read", *, runtime=None, read=None):
        self.i += 1
        if action == "splunk_read" and read is None:
            read = splunk.READ
        self.start = api.Start(action=action, expected_case_revision=self.conn.revision, read=read)
        self.runtime = runtime or self.runtime
        plan = api.preview(self.session, f"preview-{self.i}", self.start, self.runtime)
        self.op = plan.status.id
        self.confirm = api.Confirm(request=self.start, approval=feed.confirmation(plan.status),
                                   expected_generation=plan.status.generation)
        return plan

    def approve(self, runtime=None):
        return api.approve(self.session, f"approve-{self.i}", self.op, self.confirm, runtime or self.runtime)

    def command(self, step):
        status = api.current(self.session, self.op)
        return api.control(self.session, f"{step}-{self.i}", self.op,
                           api.Control(step=step, expected_generation=status.generation))

    def test_closed_request_bodies_disabled_ports_and_cancellation(self):
        for model in api.Start, api.Confirm, api.Control:
            schema = research_routes._wire(model)
            self.assertNotIn(b"$ref", encoded(schema))
        for args in (dict(action="splunk_check", read=splunk.READ), dict(action="splunk_read"),
                     dict(action="kev_refresh", host="example.invalid"), dict(action="comparison")):
            with self.assertRaises(ValidationError):
                api.Start(expected_case_revision=5, **args)
        runtime = api.Runtime()
        with self.assertRaises(EngineError) as exc:
            self.prepare("splunk_check", runtime=runtime)
        self.assertEqual(exc.exception.code, "source_unconfigured")
        preview = self.prepare("kev_refresh", runtime=runtime)
        self.assertFalse(preview.available)
        self.assertEqual(preview, api.preview(self.session, "preview-2", self.start, runtime))
        with self.assertRaises(EngineError) as exc:
            self.approve()
        self.assertEqual(exc.exception.code, "connected_disabled")
        canceled = self.command("stop")
        self.assertEqual(canceled.state, "canceled")
        self.assertEqual(self.approve(), canceled)
        self.assertFalse(self.conn.entries)

    def test_identity_only_replay_no_profile_or_secret_on_result_lookup(self):
        plan = self.prepare("splunk_check", runtime=replace(self.runtime, publish=None))
        self.assertTrue(plan.available)
        done = self.approve()
        self.assertEqual((done.state, self.conn.revision), ("committed", 5))
        self.assertFalse(self.session.publications)
        self.assertEqual(self.approve(api.Runtime()), done)
        self.assertEqual(len(self.port.calls), 2)
        self.keys._ports.unavailable = True
        receipt = api.result(self.session, self.op)
        self.assertIsNone(receipt.snapshot)
        self.assertIsNone(receipt.splunk.evidence)
        self.assertEqual(receipt.splunk.attempt_id, done.attempt_id)
        row, body = self.session.log.read(done.entry_id)
        self.assertEqual(api.validate_entry(row, body, self.fail), receipt.splunk)
        self.assertEqual(set(body["draft"]), {"action", "source_revision", "source_sha256"})
        for key in ("credential_generation", "approval", "session", "authority", "disclosure", "request_sha256"):
            self.assertNotIn(key.encode(), encoded(body))
        # A queue draft must never be accepted as an inert archive summary.
        with self.assertRaises(Problem):
            api.validate_entry(row, dict(body, draft=done.draft.model_dump(mode="json")), self.fail)
        for value in splunk.PROFILE.host, splunk.PROFILE.account, splunk.TOKEN.decode():
            self.assertNotIn(value, receipt.model_dump_json())

    def test_read_original_replay_after_revision_bump_and_archive_checks(self):
        raw = encoded(dict(preview=False, lastrow=True, result=dict(
            event_id="invented", _time="2025-01-01T09:30:00.000000+0000", _raw="private demo"))) + b"\n"
        self.port.bodies[-1] = raw
        self.prepare()
        done = self.approve()
        self.assertEqual((done.state, self.conn.revision), ("committed", 6))
        self.assertEqual(self.approve(), done)
        self.assertEqual(api.approve(self.session, "alternate", self.op, self.confirm, self.runtime), done)
        changed = self.confirm.model_copy(update={"expected_generation": 99})
        for key in ("approve-1", "alternate"):
            with self.assertRaises(Problem) as exc:
                api.approve(self.session, key, self.op, changed, self.runtime)
            self.assertEqual(exc.exception.code, "idempotency_conflict")
        self.assertEqual((self.port.opens, len(self.port.calls)), (1, 3))
        self.assertEqual(self.session.publications, ["splunk-audit.jsonl"])
        receipt = api.result(self.session, self.op)
        self.assertEqual(receipt.status, done)
        self.assertNotIn("private demo", receipt.model_dump_json())
        observed = receipt.splunk.evidence
        self.assertEqual(observed.status, "observed_supplied_window")
        self.assertEqual(len(observed.events), 1)
        self.assertEqual(observed.selection.start, splunk.READ.start)
        row, body = self.session.log.read(done.entry_id)
        files = self.session.log.files
        self.assertEqual(files[observed.selection.origin], raw)
        self.assertEqual(api.validate_entry(row, body, files.__getitem__), receipt.splunk)
        body["evidence"]["events"][0]["end"] -= 1
        with self.assertRaises(Problem):
            api.validate_entry(row, body, files.__getitem__)
        files[observed.selection.origin] = b"different"
        with self.assertRaises(Problem):
            api.result(self.session, self.op)
        self.session.active = False
        with self.assertRaises(Problem):
            self.approve()

    def test_scripted_kev_new_duplicate_and_superseding_revision(self):
        first = feed.catalog(feed.advisory())
        second = feed.catalog(feed.advisory(feed.SECOND), revision=2)
        entries = []
        for doc, revision in ((first, 6), (first, 6), (second, 7)):
            mirror = feed.mirror(encoded(doc))
            runtime = api.Runtime(mirror=mirror, publish=self.session.publish)
            plan = self.prepare("kev_refresh", runtime=runtime)
            self.assertTrue(plan.available)
            self.assertEqual(plan.disclosure.availability, "simulation_only")
            status = self.approve()
            self.assertEqual((status.state, self.conn.revision), ("committed", revision))
            self.assertEqual(self.approve(api.Runtime()), status)
            self.assertEqual(len(mirror.requests), 1)
            receipt = api.result(self.session, self.op)
            self.assertIsNone(receipt.splunk)
            entries.append(receipt.snapshot.id)
        self.assertEqual(entries[0], entries[1])
        self.assertNotEqual(entries[1], entries[2])
        self.assertEqual(self.session.publications, ["cisa-kev.json"] * 2)
        self.assertEqual(receipt.snapshot.withdrawn, 1)
        inbox.validate_history([self.session.log.read(key) for key in self.conn.entries],
                               self.session.log.files.__getitem__)

    def test_replay_outside_case_lock_rechecks_grant_before_release(self):
        mirror = feed.mirror(encoded(feed.catalog(feed.advisory())))
        self.prepare("kev_refresh", runtime=api.Runtime(mirror=mirror, publish=self.session.publish))
        self.assertEqual(self.approve().state, "committed")
        replay = api.intel.replay

        def revoke(raw, *, receipt):
            self.assertFalse(self.session.in_transaction)
            value = replay(raw, receipt=receipt)
            self.session.active = False
            return value

        with patch.object(api.intel, "replay", revoke), self.assertRaises(Problem) as exc:
            api.result(self.session, self.op)
        self.assertEqual(exc.exception.code, "defense_missing")
        self.assertEqual(len(mirror.requests), 1)

    def test_stop_while_in_flight_fences_completion_and_abandon_is_explicit(self):
        self.prepare()
        observed = []
        original = self.port.exchange

        def stop(*args):
            reply = original(*args)
            observed.append(self.command("stop").state)
            with self.assertRaises(Problem) as exc:
                self.command("recover")
            observed.append(exc.exception.code)
            return reply

        self.port.exchange = stop
        status = self.approve()
        self.assertEqual(observed, ["stopping", "defense_busy"])
        self.assertEqual((status.state, status.abandoned), ("unknown", False))
        self.assertFalse(self.conn.entries)
        self.assertEqual(self.approve(), status)
        with self.assertRaises(Problem):
            api.preview(self.session, "new", self.start, self.runtime)
        abandoned = self.command("abandon")
        self.assertTrue(abandoned.abandoned)
        self.assertEqual(abandoned.state, "unknown")
        self.assertEqual(len(self.port.calls), 1)
        self.assertEqual(self.prepare().status.state, "awaiting_confirmation")

    def test_interruption_recovery_never_dispatches_again(self):
        self.prepare()

        def interrupt(*args):
            raise Interrupted()

        self.port.exchange = interrupt
        with self.assertRaises(Interrupted):
            self.approve()
        self.assertEqual(self.approve().state, "running")
        self.assertEqual(self.command("recover").state, "unknown")
        self.assertEqual(self.approve().state, "unknown")
        self.assertEqual(self.port.opens, 1)
        with self.assertRaises(Problem):
            api.result(self.session, self.op)

    def test_revoked_access_mid_attempt_requires_fresh_grant_for_recovery(self):
        self.prepare()
        original = self.port.exchange

        def revoke(*args):
            self.session.active = False
            return original(*args)

        self.port.exchange = revoke
        with self.assertRaises(Problem) as exc:
            self.approve()
        self.assertEqual(exc.exception.code, "defense_missing")
        self.assertIsNone(exc.exception.__context__)
        self.assertFalse(self.session.publications)
        self.session.active = True
        self.session.log.session.binding = "1" * 64
        status = self.approve()
        self.assertFalse(status.current_session)
        self.assertEqual(status.state, "running")
        self.assertEqual(self.command("recover").state, "unknown")
        self.assertEqual(len(self.port.calls), 1)

    def test_write_grant_downgrade_stops_next_exchange(self):
        self.prepare()
        original = self.port.exchange

        def downgrade(*args):
            self.session.can_write = False
            return original(*args)

        self.port.exchange = downgrade
        with self.assertRaises(Problem):
            self.approve()
        self.assertEqual(api.current(self.session, self.op).state, "running")
        self.assertEqual(len(self.port.calls), 1)
        self.assertFalse(self.session.publications)
        self.session.can_write = True
        self.assertEqual(self.command("recover").state, "unknown")

    def test_stale_case_profile_session_expiry_and_wrong_digest_before_claim(self):
        self.prepare()
        profile = splunk.PROFILE.model_copy(update={"credential_generation": 2})
        with self.assertRaises(Problem):
            self.approve(replace(self.runtime, binding=lambda: profile))
        self.conn.revision += 1
        with self.assertRaises(Problem):
            self.approve()
        self.conn.revision -= 1
        wrong = api.Approval(confirm=True, digest="a" * 64)
        with self.assertRaises(Problem):
            api.approve(self.session, "bad", self.op,
                        self.confirm.model_copy(update={"approval": wrong}), self.runtime)
        self.session.log.session.binding = "1" * 64
        with self.assertRaises(Problem):
            self.approve()
        self.session.log.session.binding = "e" * 64
        self.conn.now += timedelta(seconds=120)
        with self.assertRaises(Problem):
            self.approve()
        self.assertEqual(self.port.opens, 0)
        self.assertEqual(self.command("recover").state, "stale")

    def test_rotation_at_publication_rolls_back_provisional_association(self):
        def rotate(*args):
            self.session.publish(*args)
            self.keys.change("rotate", hidden_input=lambda: splunk.SecretValue(b"synthetic-replacement"))

        self.prepare(runtime=replace(self.runtime, publish=rotate))
        status = self.approve()
        self.assertEqual(self.keys.status().generation, 2)
        self.assertEqual(status.state, "unknown")
        self.assertEqual(self.approve(), status)
        self.assertEqual(len(self.port.calls), 3)
        self.assertFalse(self.conn.entries or self.session.log.files)
        self.assertEqual(self.conn.revision, 5)

    def test_case_cas_conflict_rolls_back_entry_stage_and_publication(self):
        self.conn.conflict = True
        self.prepare()
        status = self.approve()
        self.assertEqual(status.state, "unknown")
        self.assertIsNone(status.result_sha256)
        self.assertFalse(self.conn.entries or self.session.log.files)
        self.assertEqual(self.approve(), status)
        self.assertEqual(self.port.opens, 1)

    def test_acknowledgement_loss_after_commit_recovers_exact_alert_receipt(self):
        def lose(*args):
            self.session.publish(*args)
            self.session.lose_ack = True

        self.prepare(runtime=replace(self.runtime, publish=lose),
                     read=splunk.READ.model_copy(update={"channel": "alert"}))
        done = self.approve()
        self.assertEqual(done.state, "committed")
        self.assertEqual(self.approve(), done)
        self.assertEqual(self.port.opens, 1)
        self.assertEqual(self.session.publications, ["splunk-alert.jsonl"])
        self.assertEqual(self.conn.revision, 6)
        receipt = api.result(self.session, self.op)
        self.assertEqual(receipt.splunk.evidence.selection.channel, "alert")
        self.assertEqual(receipt.splunk.evidence.status, "verified_empty_supplied_window")

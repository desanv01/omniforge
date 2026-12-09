"""Owned temporary SQLite CAS and fake providers; no application DB/client."""
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

from adapters.models.deepseek import ProviderFailure
from adapters.models.routing_attempt_accounting import Snapshot, restore
from adapters.models.routing_checkpoint import RoutingCheckpoint
from tests.contracts.providers import test_routing_gateway as scripted


class CheckpointTests(unittest.TestCase):
    def test_first_global_timeout_before_attempt_deadline_assignment(self):
        for checkpointed in (False, True):
            gateway, scripts = self.fixture.gateway([scripted.response()])
            ticks = iter((0, 10))
            gateway.clock = lambda: next(ticks)
            acknowledgements = []
            def ack(result):
                acknowledgements.append(result)
                return True
            result = gateway.complete("investigator", self.fixture.ctx, self.fixture.payload,
                                      self.fixture.budget, store=self.fixture.store,
                                      checkpoint=ack if checkpointed else None)
            with self.subTest(checkpointed=checkpointed):
                self.assertEqual(result.error, "provider_timeout")
                self.assertEqual(len(result.attempts), 1)
                self.assertFalse(result.attempts[0].dispatched)
                self.assertEqual(result.attempts[0].error, "provider_timeout")
                self.assertEqual(result.usage.calls, 0)
                self.assertEqual(result.usage.charged_input, 0)
                self.assertEqual(result.usage.input_tokens.value, 0)
                self.assertFalse(scripts[0].calls)
                self.assertFalse(self.fixture.store.refs)
                self.assertEqual(len(acknowledgements), int(checkpointed))

    def setUp(self):
        self.fixture = scripted.GatewayTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "checkpoint.sqlite"
        self.base = Snapshot(run_id=self.fixture.ctx.case_id, revision=1, budget=self.fixture.budget,
                             profiles=tuple((p.id, p.revision) for p in self.fixture.profiles))
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("pragma synchronous=FULL")
            conn.execute("create table checkpoint (id integer primary key, value blob not null)")
            conn.execute("insert into checkpoint values(1, ?)", (self.base.model_dump_json().encode(),))
        self.writes = 0

    def read(self):
        with closing(sqlite3.connect(self.path)) as conn:
            return conn.execute("select value from checkpoint where id=1").fetchone()[0]

    def commit(self, expected, replacement, *, exclusive=False):
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("pragma synchronous=FULL")
            conn.execute("begin immediate")
            current = conn.execute("select value from checkpoint where id=1").fetchone()[0]
            if exclusive and current != expected:
                raise ValueError("Exclusive pending CAS refused")
            if current != replacement:
                if current != expected:
                    raise ValueError("CAS refused")
                conn.execute("update checkpoint set value=? where id=1", (replacement,))
                self.writes += 1
        return replacement  # AFTER commit and explicit connection close

    def run_gateway(self, gateway, port):
        return gateway.complete("investigator", self.fixture.ctx, self.fixture.payload,
                                self.fixture.budget, store=self.fixture.store, checkpoint=port)

    def test_pending_persisted_before_each_port_finalized_same_rows_and_replay(self):
        observed = []
        def action(profile, secret, payload, timeout):
            snapshot = restore(self.read(), run_id=self.base.run_id, revision=1)
            observed.append(snapshot)
            self.assertEqual(snapshot.records[-1].status, "pending")
            self.assertGreater(snapshot.records[-1].charged_input, 1024)
            if len(observed) == 1:
                raise ProviderFailure("provider_unavailable")
            return scripted.response(22, 9)
        gateway, scripts = self.fixture.gateway([action, action])
        port = RoutingCheckpoint(self.base, round_number=1, commit=self.commit)
        result = self.run_gateway(gateway, port)
        persisted = restore(self.read(), run_id=self.base.run_id, revision=1)
        self.assertEqual(result.stop_reason, "succeeded")
        self.assertEqual([r.status for r in persisted.records], ["final", "final"])
        self.assertEqual([r.ordinal for r in persisted.records], [1, 2])
        self.assertEqual(self.writes, 4)
        self.assertTrue(port(result))
        self.assertEqual(self.writes, 4)
        self.fixture.assert_cleared()

    def test_precommit_false_exception_cas_or_control_refuses_provider(self):
        for mode in ("false", "exception", "cas", "control"):
            gateway, scripts = self.fixture.gateway([scripted.response()])
            def refusing(expected, replacement, *, exclusive):
                if mode == "false":
                    return False
                if mode == "control":
                    raise KeyboardInterrupt()
                raise ValueError("CAS or disk failure")
            port = RoutingCheckpoint(self.base, round_number=1, commit=refusing)
            if mode == "control":
                with self.assertRaises(KeyboardInterrupt):
                    self.run_gateway(gateway, port)
            else:
                self.assertEqual(self.run_gateway(gateway, port).stop_reason, "checkpoint_unknown")
            self.assertTrue(port.unknown)
            self.assertFalse(scripts[0].calls)
            self.assertEqual(gateway.last_result.attempts[-1].status, "pending")
            with self.assertRaises(ValueError):
                port(gateway.last_result)
            self.fixture.assert_cleared()

    def test_committed_pending_lost_ack_restart_never_releases_dispatch(self):
        gateway, scripts = self.fixture.gateway([scripted.response()])
        def lost(expected, replacement, *, exclusive):
            self.commit(expected, replacement, exclusive=exclusive)
            raise OSError("lost acknowledgement")
        port = RoutingCheckpoint(self.base, round_number=1, commit=lost)
        result = self.run_gateway(gateway, port)
        self.assertEqual(result.stop_reason, "checkpoint_unknown")
        self.assertFalse(scripts[0].calls)
        persisted = restore(self.read(), run_id=self.base.run_id, revision=1)
        self.assertEqual(persisted.records[-1].status, "pending")
        with self.assertRaises(ValueError):
            RoutingCheckpoint(persisted, round_number=1, commit=self.commit)
        with self.assertRaises(ValueError):
            RoutingCheckpoint(persisted, round_number=2, commit=self.commit)

    def test_final_commit_ambiguity_stops_fallback_and_preserves_durable_pending(self):
        gateway, scripts = self.fixture.gateway([ProviderFailure("provider_unavailable"), scripted.response()])
        def final_refused(expected, replacement, *, exclusive):
            if b'"status":"final"' in replacement:
                raise OSError("final commit unavailable")
            return self.commit(expected, replacement, exclusive=exclusive)
        port = RoutingCheckpoint(self.base, round_number=1, commit=final_refused)
        result = self.run_gateway(gateway, port)
        self.assertEqual(result.stop_reason, "checkpoint_unknown")
        self.assertEqual(len(scripts[0].calls), 1)
        self.assertFalse(scripts[1].calls)
        self.assertEqual(restore(self.read(), run_id=self.base.run_id, revision=1).records[-1].status, "pending")

    def test_actual_cas_conflict_and_default_gateway_behavior(self):
        gateway, scripts = self.fixture.gateway([scripted.response()])
        with closing(sqlite3.connect(self.path)) as conn, conn:
            conn.execute("update checkpoint set value=?", (b"foreign",))
        result = self.run_gateway(gateway, RoutingCheckpoint(self.base, round_number=1, commit=self.commit))
        self.assertEqual(result.stop_reason, "checkpoint_unknown")
        self.assertFalse(scripts[0].calls)
        gateway, scripts = self.fixture.gateway([scripted.response()])
        self.assertEqual(self.fixture.run_gateway(gateway).stop_reason, "succeeded")

    def test_pending_exceeding_canonical_global_budget_never_commits_or_dispatches(self):
        from adapters.models.contracts import Budget
        small = Snapshot(run_id=self.base.run_id, revision=1,
                         budget=Budget(calls=1, input_tokens=1, output_tokens=1, wall_seconds=10, tool_bytes=0),
                         profiles=self.base.profiles)
        gateway, scripts = self.fixture.gateway([scripted.response()])
        port = RoutingCheckpoint(small, round_number=1, commit=self.commit)
        result = self.run_gateway(gateway, port)
        self.assertEqual(result.stop_reason, "checkpoint_unknown")
        self.assertFalse(scripts[0].calls)
        self.assertEqual(self.writes, 0)

    def test_final_ack_revocation_cancel_or_timeout_keeps_spend_without_publication_or_fallback(self):
        for mode in ("authority", "canceled", "timeout"):
            for fallback in (False, True):
                self.fixture.revoked.clear()
                self.fixture.canceled, self.fixture.t = False, 0
                with closing(sqlite3.connect(self.path)) as conn, conn:
                    conn.execute("update checkpoint set value=?", (self.base.model_dump_json().encode(),))
                def changing(expected, replacement, *, exclusive):
                    ack = self.commit(expected, replacement, exclusive=exclusive)
                    if not exclusive:
                        if mode == "authority":
                            self.fixture.revoked.add(self.fixture.profiles[0].id)
                        elif mode == "canceled":
                            self.fixture.canceled = True
                        else:
                            self.fixture.t = 3
                    return ack
                gateway, scripts = self.fixture.gateway([ProviderFailure("provider_unavailable") if fallback else scripted.response(),
                                                         scripted.response()])
                result = self.run_gateway(gateway, RoutingCheckpoint(self.base, round_number=1, commit=changing))
                self.assertEqual(result.error, {"authority": "forbidden", "canceled": "canceled", "timeout": "provider_timeout"}[mode])
                self.assertIsNone(result.response)
                self.assertFalse(scripts[1].calls)
                persisted = restore(self.read(), run_id=self.base.run_id, revision=1)
                self.assertEqual(len(persisted.records), 1)
                self.assertEqual(persisted.records[0].status, "final")
                self.assertEqual(persisted.records[0].charged_input, result.usage.charged_input)
                self.assertEqual(persisted.records[0].error, "provider_unavailable" if fallback else None)

    def test_competing_pending_claim_only_winner_dispatches_settled_replay_no_new_claim(self):
        loser, loser_scripts = self.fixture.gateway([scripted.response()])
        loser_port = RoutingCheckpoint(self.base, round_number=1, commit=self.commit)
        loser_results = []
        def competing(expected, replacement, *, exclusive):
            ack = self.commit(expected, replacement, exclusive=exclusive)
            if exclusive:
                loser_results.append(self.run_gateway(loser, loser_port))
            return ack
        winner, winner_scripts = self.fixture.gateway([scripted.response()])
        winner_port = RoutingCheckpoint(self.base, round_number=1, commit=competing)
        result = self.run_gateway(winner, winner_port)
        self.assertEqual(result.stop_reason, "succeeded")
        self.assertEqual(loser_results[0].stop_reason, "checkpoint_unknown")
        self.assertEqual(len(winner_scripts[0].calls), 1)
        self.assertFalse(loser_scripts[0].calls)
        persisted = restore(self.read(), run_id=self.base.run_id, revision=1)
        self.assertEqual(len(persisted.records), 1)
        self.assertEqual(persisted.records[0].charged_input, result.usage.charged_input)
        self.assertTrue(winner_port(result))
        self.assertEqual(len(winner_scripts[0].calls), 1)
        self.assertEqual(self.writes, 2)

    def test_checkpointed_already_timed_out_attempt_allows_only_fresh_global_fallback(self):
        def slow(*args):
            self.fixture.t = 3  # local timeout observed BEFORE final persistence
            return scripted.response(8, 4)
        gateway, scripts = self.fixture.gateway([slow, scripted.response()])
        port = RoutingCheckpoint(self.base, round_number=1, commit=self.commit)
        result = self.run_gateway(gateway, port)
        self.assertEqual(result.stop_reason, "succeeded")
        self.assertEqual(result.attempts[0].error, "provider_timeout")
        self.assertEqual([len(script.calls) for script in scripts], [1, 1])
        self.assertEqual(scripts[1].calls[0][3], 3)
        self.assertEqual(result.usage.input_tokens.value, 18)
        persisted = restore(self.read(), run_id=self.base.run_id, revision=1)
        self.assertEqual([row.status for row in persisted.records], ["final", "final"])
        self.assertEqual(persisted.records[0].error, "provider_timeout")

    def test_already_timed_out_attempt_cannot_fallback_after_ack_exhausts_global_time(self):
        def slow(*args):
            self.fixture.t = 3
            return scripted.response(8, 4)
        def exhausting(expected, replacement, *, exclusive):
            ack = self.commit(expected, replacement, exclusive=exclusive)
            if not exclusive:
                self.fixture.t = 10
            return ack
        gateway, scripts = self.fixture.gateway([slow, scripted.response()])
        result = self.run_gateway(gateway, RoutingCheckpoint(self.base, round_number=1, commit=exhausting))
        self.assertEqual(result.error, "provider_timeout")
        self.assertIsNone(result.response)
        self.assertFalse(scripts[1].calls)
        persisted = restore(self.read(), run_id=self.base.run_id, revision=1)
        self.assertEqual(persisted.records[0].status, "final")
        self.assertEqual(persisted.records[0].charged_input, result.usage.charged_input)

    def test_early_provider_timeout_does_not_hide_new_local_expiry_during_ack(self):
        def expiring(expected, replacement, *, exclusive):
            ack = self.commit(expected, replacement, exclusive=exclusive)
            if not exclusive:
                self.fixture.t = 3
            return ack
        gateway, scripts = self.fixture.gateway([ProviderFailure("provider_timeout"), scripted.response()])
        result = self.run_gateway(gateway, RoutingCheckpoint(self.base, round_number=1, commit=expiring))
        self.assertEqual(result.error, "provider_timeout")
        self.assertFalse(scripts[1].calls)
        self.assertEqual(restore(self.read(), run_id=self.base.run_id, revision=1).records[0].status, "final")


if __name__ == "__main__":
    unittest.main()

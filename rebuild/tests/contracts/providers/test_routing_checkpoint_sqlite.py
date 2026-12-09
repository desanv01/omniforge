from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

from adapters.models.routing_attempt_accounting import Snapshot, restore, usage
from adapters.models.routing_checkpoint import RoutingCheckpoint
from adapters.models.deepseek import ProviderFailure
from services.api.providers.routing_checkpoint_sqlite import SQLiteRoutingCheckpoint
from tests.contracts.providers import test_routing_gateway as scripted


class SQLiteCheckpointTests(unittest.TestCase):
    def test_precommit_scope_rollback_or_rebegin_cannot_release_provider(self):
        for rebegin in (False, True):
            # Separate operation revision per case without reusing poisoned owner.
            adapter = self.adapter()
            if not rebegin:
                adapter.create()
            fired = []
            def interfering(*args):
                row = adapter.connection.execute("select value from routing_attempt_checkpoints").fetchone()
                if adapter.connection.in_transaction and b'"status":"pending"' in row[0] and not fired:
                    fired.append(True)
                    adapter.connection.rollback()
                    if rebegin:
                        adapter.connection.execute("begin immediate")
                return True
            adapter.scope = interfering
            gateway, scripts = self.fixture.gateway([scripted.response()])
            result = self.run_gateway(gateway, adapter)
            self.assertEqual(result.stop_reason, "checkpoint_unknown")
            self.assertTrue(adapter.unknown)
            self.assertEqual(fired, [True])
            self.assertFalse(scripts[0].calls)
            persisted = restore(self.adapter().read(), run_id=self.base.run_id, revision=1)
            self.assertEqual(persisted.records, ())

    def test_postcommit_scope_replacement_cannot_acknowledge_provider(self):
        adapter = self.adapter()
        adapter.create()
        fired = []
        def replacing(*args):
            row = adapter.connection.execute("select value from routing_attempt_checkpoints").fetchone()
            if not adapter.connection.in_transaction and b'"status":"pending"' in row[0] and not fired:
                fired.append(True)
                adapter.connection.execute("update routing_attempt_checkpoints set value=?", (adapter.seed,))
                adapter.connection.commit()
            return True
        adapter.scope = replacing
        gateway, scripts = self.fixture.gateway([scripted.response()])
        self.assertEqual(self.run_gateway(gateway, adapter).stop_reason, "checkpoint_unknown")
        self.assertTrue(adapter.unknown)
        self.assertFalse(scripts[0].calls)
        self.assertEqual(fired, [True])

    def setUp(self):
        self.fixture = scripted.GatewayTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "owned.sqlite"
        self.connections = []
        self.addCleanup(lambda: [conn.close() for conn in self.connections])
        self.base = Snapshot(run_id=self.fixture.ctx.case_id, revision=1, budget=self.fixture.budget,
                             profiles=tuple((p.id, p.revision) for p in self.fixture.profiles))

    def adapter(self, scope=lambda *args: True):
        conn = sqlite3.connect(self.path)
        self.connections.append(conn)
        return SQLiteRoutingCheckpoint(conn, root=self.directory.name, baseline=self.base,
                                       round_number=1, current_scope=scope)

    def run_gateway(self, gateway, adapter):
        return gateway.complete("investigator", self.fixture.ctx, self.fixture.payload, self.fixture.budget,
                                store=self.fixture.store, checkpoint=RoutingCheckpoint(self.base, round_number=1, commit=adapter))

    def test_two_connections_one_pending_claim_provider_and_reopened_exact_spend(self):
        first, second = self.adapter(), self.adapter()
        first.create()
        loser, loser_scripts = self.fixture.gateway([scripted.response()])
        loser_results = []
        def compete(profile, secret, payload, timeout):
            persisted = restore(second.read(), run_id=self.base.run_id, revision=1)
            self.assertEqual(persisted.records[-1].status, "pending")
            loser_results.append(self.run_gateway(loser, second))
            return scripted.response(31, 8)
        winner, winner_scripts = self.fixture.gateway([compete])
        result = self.run_gateway(winner, first)
        self.assertEqual(result.stop_reason, "succeeded")
        self.assertEqual(loser_results[0].stop_reason, "checkpoint_unknown")
        self.assertFalse(loser_scripts[0].calls)
        self.assertEqual(len(winner_scripts[0].calls), 1)
        persisted = restore(self.adapter().read(), run_id=self.base.run_id, revision=1)
        self.assertEqual(len(persisted.records), 1)
        self.assertEqual(persisted.records[0].status, "final")
        self.assertEqual(usage(persisted).charged_input, result.usage.charged_input)
        self.assertEqual(usage(persisted).input_tokens.value, 31)
        self.fixture.assert_cleared()

    def test_postcommit_scope_loss_is_unknown_and_pending_restart_cannot_dispatch(self):
        adapter = self.adapter()
        adapter.create()
        def scope(*args):
            row = adapter.connection.execute("select value from routing_attempt_checkpoints").fetchone()
            return adapter.connection.in_transaction or b'"status":"pending"' not in row[0]
        adapter.scope = scope
        gateway, scripts = self.fixture.gateway([scripted.response()])
        result = self.run_gateway(gateway, adapter)
        self.assertEqual(result.stop_reason, "checkpoint_unknown")
        self.assertTrue(adapter.unknown)
        self.assertFalse(scripts[0].calls)
        with self.assertRaises(RuntimeError):
            adapter.read()
        pending = restore(self.adapter().read(), run_id=self.base.run_id, revision=1)
        self.assertEqual(pending.records[-1].status, "pending")
        with self.assertRaises(ValueError):
            RoutingCheckpoint(pending, round_number=1, commit=self.adapter())
        fresh, fresh_scripts = self.fixture.gateway([scripted.response()])
        self.assertEqual(self.run_gateway(fresh, self.adapter()).stop_reason, "checkpoint_unknown")
        self.assertFalse(fresh_scripts[0].calls)

    def test_checkpointed_timeout_fallback_and_settled_replay(self):
        adapter = self.adapter()
        adapter.create()
        def slow(*args):
            self.fixture.t = 3
            return scripted.response(8, 4)
        gateway, scripts = self.fixture.gateway([slow, scripted.response()])
        port = RoutingCheckpoint(self.base, round_number=1, commit=adapter)
        result = gateway.complete("investigator", self.fixture.ctx, self.fixture.payload, self.fixture.budget,
                                  store=self.fixture.store, checkpoint=port)
        self.assertEqual(result.stop_reason, "succeeded")
        self.assertEqual([len(script.calls) for script in scripts], [1, 1])
        before = adapter.read()
        self.assertTrue(port(result))
        self.assertEqual(adapter.read(), before)
        state = restore(before, run_id=self.base.run_id, revision=1)
        self.assertEqual([row.status for row in state.records], ["final", "final"])
        self.assertEqual(state.records[0].error, "provider_timeout")

    def test_fresh_scope_and_owned_root_refuse_before_provider(self):
        adapter = self.adapter()
        adapter.create()
        adapter.scope = lambda *args: False
        gateway, scripts = self.fixture.gateway([ProviderFailure("provider_unavailable")])
        self.assertEqual(self.run_gateway(gateway, adapter).stop_reason, "checkpoint_unknown")
        self.assertFalse(scripts[0].calls)
        with tempfile.TemporaryDirectory() as foreign:
            with self.assertRaises(RuntimeError):
                SQLiteRoutingCheckpoint(adapter.connection, root=foreign, baseline=self.base,
                                        round_number=1, current_scope=lambda *args: True)


if __name__ == "__main__":
    unittest.main()

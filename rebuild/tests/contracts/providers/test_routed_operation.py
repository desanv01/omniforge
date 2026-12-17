from contextlib import closing
from dataclasses import replace
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from adapters.models.routing_attempt_accounting import Snapshot, restore, usage, reconcile
from adapters.models.routing_gateway import Attempt, GatewayResult, _usage
from adapters.models.deepseek import ProviderFailure
from services.api.providers.routed_operation import AdmittedRouteOperation, run_routed_operation
from services.api.providers import routed_operation as composition
from services.api.providers.routing_checkpoint_sqlite import SQLiteRoutingCheckpoint
from tests.contracts.providers import test_routing_gateway as scripted


class RoutedOperationTests(unittest.TestCase):
    def test_final_readback_revocation_strips_response_but_retains_spend(self):
        revoked = []
        class ReadbackRevocation(SQLiteRoutingCheckpoint):
            reads = 0
            def read(adapter):
                adapter.reads += 1
                if adapter.reads == 2:
                    revoked.append(True)
                return super().read()
        gateway, scripts = self.fixture.gateway([scripted.response(31, 8)])
        with patch.object(composition, "SQLiteRoutingCheckpoint", ReadbackRevocation):
            result = self.run_operation(gateway, current=lambda binding: None if revoked else binding)
        self.assertEqual(result.disposition, "unknown")
        self.assertFalse(result.durable_readback)
        self.assertIsNone(result.gateway_result.response)
        self.assertIsNone(result.gateway_result.selected_profile)
        self.assertEqual(result.canonical_usage.calls, 1)
        self.assertEqual(result.canonical_usage.input_tokens.value, 31)
        self.assertEqual(len(scripts[0].calls), 1)

    def test_ambiguous_owned_close_strips_response_and_preserves_canonical_spend(self):
        gateway, scripts = self.fixture.gateway([scripted.response(32, 9)])
        def failed_close(connection):
            connection.close()
            raise OSError("synthetic close ambiguity")
        with patch.object(composition, "_close_owned", side_effect=failed_close) as closer:
            result = self.run_operation(gateway)
        closer.assert_called_once()
        self.assertEqual(result.disposition, "unknown")
        self.assertFalse(result.connection_settled)
        self.assertIsNone(result.gateway_result.response)
        self.assertEqual(result.canonical_usage.input_tokens.value, 32)
        self.assertEqual(result.canonical_usage.calls, 1)

    def test_stale_shared_last_result_not_adopted_on_reentry_or_preflight(self):
        gateway, scripts = self.fixture.gateway([scripted.response(99, 9)])
        old = self.fixture.run_gateway(gateway)
        self.assertIsNotNone(old.response)
        gateway.running = True  # another synchronous invocation owns this gateway
        try:
            result = self.run_operation(gateway)
        finally:
            gateway.running = False
        self.assertIsNone(result.gateway_result)
        self.assertEqual(result.canonical_usage.calls, 0)
        self.assertEqual(len(scripts[0].calls), 1)
        result = self.run_operation(gateway, elapsed_seconds=999)
        self.assertIsNone(result.gateway_result)
        self.assertIsNone(result.canonical_usage)
        self.assertEqual(len(scripts[0].calls), 1)

    def setUp(self):
        self.fixture = scripted.GatewayTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / "operation.sqlite"
        snapshot = Snapshot(run_id=self.fixture.ctx.case_id, revision=1, budget=self.fixture.budget,
                            profiles=tuple((p.id, p.revision) for p in self.fixture.profiles))
        self.binding = AdmittedRouteOperation(snapshot, self.fixture.ctx, 1, "investigator", Path(self.directory.name))
        self.opened = []
        with closing(sqlite3.connect(self.path)) as conn:
            SQLiteRoutingCheckpoint(conn, root=self.binding.root, baseline=snapshot, round_number=1,
                                    current_scope=lambda *args: True).create()

    def connect(self, binding):
        conn = sqlite3.connect(self.path)
        self.opened.append(conn)
        return conn

    def run_operation(self, gateway, **kwargs):
        args = dict(enabled=True, admit=lambda: self.binding, current=lambda binding: binding,
                    open_connection=self.connect, gateway=gateway, store=self.fixture.store, elapsed_seconds=0)
        args.update(kwargs)
        result = run_routed_operation(**args)
        for conn in self.opened:
            with self.assertRaises(sqlite3.ProgrammingError):
                conn.execute("select 1")
        return result

    def test_actual_scripted_fallback_canonical_replacement_usage_and_close(self):
        gateway, scripts = self.fixture.gateway([ProviderFailure("provider_unavailable"), scripted.response(25, 7)])
        result = self.run_operation(gateway)
        self.assertEqual(result.disposition, "completed")
        self.assertTrue(result.durable_readback and result.connection_settled)
        self.assertEqual(result.canonical_usage.calls, 2)
        self.assertEqual(result.canonical_usage.known_input_subtotal, 25)
        self.assertIsNone(result.canonical_usage.input_tokens.value)
        self.assertEqual(result.canonical_usage.charged_input, result.gateway_result.usage.charged_input)
        self.assertEqual([len(s.calls) for s in scripts], [1, 1])
        with closing(sqlite3.connect(self.path)) as conn:
            raw = conn.execute("select value from routing_attempt_checkpoints").fetchone()[0]
        self.assertEqual(usage(restore(raw, run_id=self.binding.snapshot.run_id, revision=1)), result.canonical_usage)

    def test_refused_cas_no_paid_call_and_closed_connection(self):
        gateway, scripts = self.fixture.gateway([scripted.response()])
        def compete():
            row = Attempt(1, "investigator", self.fixture.profiles[0].id, 1, False, "forbidden", _usage())
            competing = reconcile(self.binding.snapshot, run_id=self.binding.snapshot.run_id, revision=1,
                                  round_number=1, result=GatewayResult((row,), _usage(), "forbidden", "forbidden"))
            with closing(sqlite3.connect(self.path)) as other:
                adapter = SQLiteRoutingCheckpoint(other, root=self.binding.root, baseline=self.binding.snapshot,
                                                  round_number=1, current_scope=lambda *args: True)
                adapter(self.binding.snapshot.model_dump_json().encode(), competing.model_dump_json().encode(), exclusive=False)
        self.fixture.store.hook = compete
        result = self.run_operation(gateway)
        self.assertEqual(result.disposition, "unknown")
        self.assertFalse(scripts[0].calls)
        self.assertTrue(result.connection_settled)

    def test_disabled_and_revoked_admission_never_open_connection(self):
        gateway, scripts = self.fixture.gateway([scripted.response()])
        result = self.run_operation(gateway, enabled=False, admit=lambda: (_ for _ in ()).throw(AssertionError()))
        self.assertEqual(result.disposition, "disabled")
        result = self.run_operation(gateway, current=lambda binding: None)
        self.assertEqual(result.disposition, "refused")
        self.assertFalse(self.opened)
        self.assertFalse(scripts[0].calls)


if __name__ == "__main__":
    unittest.main()

from dataclasses import replace
from pathlib import Path
import unittest
from uuid import uuid4

from adapters.models.contracts import Answer, Budget, ProviderResult, ReadOnlyContext
from adapters.models.routing_gateway import Attempt, GatewayResult, _usage
from adapters.models.routing_attempt_accounting import Snapshot, reconcile, usage
from services.api.providers.routed_operation import AdmittedRouteOperation, RoutedOperationReceipt
from services.api.providers.routed_answer_accounting import replace_routed_answer_usage


class RoutedAnswerAccountingTests(unittest.TestCase):
    def setUp(self):
        self.profile = uuid4()
        self.base = Snapshot(run_id=uuid4(), revision=3, profiles=((self.profile, 1),),
                             budget=Budget(calls=4, input_tokens=10000, output_tokens=1000, tool_bytes=64, wall_seconds=10))
        context = ReadOnlyContext(uuid4(), "synthetic", "PRIVATE", (), lambda *args: b"", lambda p: True, lambda: False)
        self.binding = AdmittedRouteOperation(self.base, context, 1, "investigator", Path("unused"))
        self.answer = Answer(observations=(), claims=(), outcome="insufficient_data", reason="Synthetic validated answer")
        self.wrapper = ProviderResult(self.answer, replace(_usage(True, 9000, 500), tool_bytes=7))

    def receipt(self, *, pending=False, overrun=False):
        first = Attempt(1, "investigator", self.profile, 1, True, "provider_timeout",
                        _usage(True, 1200, 100), "pending" if pending else "final")
        rows = (first,) if pending else (first, Attempt(2, "investigator", self.profile, 1, True, None,
                            _usage(True, 1300, 100, {"usage": {"prompt_tokens": 20000 if overrun else 25, "completion_tokens": 7}})))
        snapshot = reconcile(self.base, run_id=self.base.run_id, revision=3, round_number=1,
                             result=GatewayResult(rows, _usage(), "succeeded", None))
        return RoutedOperationReceipt("unknown" if pending else "completed", usage(snapshot), snapshot,
                                      durable_readback=not pending, connection_settled=True)

    def test_replaces_wrapper_once_preserves_unknown_subtotals_and_tool_bytes(self):
        receipt = self.receipt()
        result = replace_routed_answer_usage(self.wrapper, receipt, binding=self.binding)
        self.assertEqual(result.usage.calls, 2)
        self.assertEqual(result.usage.charged_input, 2500)
        self.assertEqual(result.usage.reserved_output, 200)
        self.assertIsNone(result.usage.input_tokens.value)
        self.assertEqual(result.usage.known_input_subtotal, 25)
        self.assertEqual(result.usage.tool_bytes, 7)
        self.assertEqual(result.usage.cost.state, "unknown")
        self.assertEqual(result.answer, self.answer)
        self.assertEqual(replace_routed_answer_usage(result, receipt, binding=self.binding), result)

    def test_pending_refused_close_and_overrun_keep_spend_strip_answer(self):
        for receipt in (self.receipt(pending=True), replace(self.receipt(), disposition="blocked"),
                        replace(self.receipt(), durable_readback=False), replace(self.receipt(), connection_settled=False),
                        self.receipt(overrun=True)):
            result = replace_routed_answer_usage(self.wrapper, receipt, binding=self.binding)
            self.assertIsNone(result.answer)
            self.assertIsNotNone(result.error)
            self.assertGreaterEqual(result.usage.charged_input, 1200)
        result = replace_routed_answer_usage(replace(self.wrapper, error="canceled"), self.receipt(), binding=self.binding)
        self.assertEqual(result.error, "canceled")
        self.assertIsNone(result.answer)

    def test_foreign_scope_gap_or_forged_aggregate_refuses(self):
        receipt = self.receipt()
        for binding in (replace(self.binding, snapshot=self.base.model_copy(update={"run_id": uuid4()})),
                        replace(self.binding, snapshot=self.base.model_copy(update={"revision": 4})),
                        replace(self.binding, round_number=2), replace(self.binding, role="reviewer")):
            with self.assertRaises(ValueError):
                replace_routed_answer_usage(self.wrapper, receipt, binding=binding)
        with self.assertRaises(ValueError):
            replace_routed_answer_usage(self.wrapper, replace(receipt, canonical_usage=self.wrapper.usage), binding=self.binding)

    def test_later_round_replaces_cumulative_total_not_add_previous_round(self):
        first = self.receipt()
        next_binding = replace(self.binding, snapshot=first.canonical_snapshot, round_number=2)
        row = Attempt(1, "investigator", self.profile, 1, True, None,
                      _usage(True, 1400, 100, {"usage": {"prompt_tokens": 30, "completion_tokens": 8}}))
        snapshot = reconcile(first.canonical_snapshot, run_id=self.base.run_id, revision=3, round_number=2,
                             result=GatewayResult((row,), _usage(), "succeeded", None))
        receipt = RoutedOperationReceipt("completed", usage(snapshot), snapshot, durable_readback=True)
        previous = replace_routed_answer_usage(self.wrapper, first, binding=self.binding)
        result = replace_routed_answer_usage(previous, receipt, binding=next_binding)
        self.assertEqual(result.usage.calls, 3)
        self.assertEqual(result.usage.charged_input, 3900)
        self.assertEqual(result.usage.known_input_subtotal, 55)


if __name__ == "__main__":
    unittest.main()

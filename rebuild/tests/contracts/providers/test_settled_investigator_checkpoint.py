"""Synthetic metadata/live-port tests; no persistence or continuation execution."""
from dataclasses import replace
import unittest
from uuid import uuid4

from adapters.models.contracts import Budget, Measurement, Usage
from services.api.providers.evidence_search import SelectedEvidence
from services.api.providers import settled_investigator_checkpoint as checkpoint
from services.api.streams import PrincipalContext


def known(value):
    return Measurement(value=value, state="known", provenance="provider reported; not independently metered")


class SettledCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.principal = PrincipalContext(uuid4(), "e" * 64)
        budget = Budget(calls=3, input_tokens=10000, output_tokens=1536, tool_bytes=65564, wall_seconds=30)
        selected = (SelectedEvidence(uuid4(), 1, "a" * 64, 38), SelectedEvidence(uuid4(), 2, "b" * 64, 30))
        self.binding = checkpoint.InvestigatorCheckpointBinding(uuid4(), self.principal.principal_id, uuid4(), 7,
            selected, uuid4(), 3, budget, 1000, 31000, "1" * 64, "2" * 64, "3" * 64, "4" * 64)
        usage = Usage(2, known(70), known(45), tool_bytes=65564, reserved_input=2000, reserved_output=1024,
                      known_input_subtotal=70, known_output_subtotal=45, charged_input=2000, charged_output=1024)
        self.receipt = checkpoint.SettledCheckpointReceipt(uuid4(), self.binding.operation_id, 1, 2,
            checkpoint.binding_digest(self.binding), uuid4(), "c" * 64, "settled", usage)
        # Independent fake app-store head is fixed before any observed request.
        query = checkpoint.CheckpointQuery(self.receipt.operation_id, self.receipt.checkpoint_id, 1, 2,
            self.receipt.binding_sha256, checkpoint.receipt_digest(self.receipt), self.receipt.state_reference,
            self.receipt.state_sha256)
        self.proof = checkpoint.AppCheckpointObservation(query, self.receipt.checkpoint_id, 1, "settled", 0, 0, False)
        self.authority_calls, self.observations = [], []
        self.current_time = 2000

    def authority(self, principal, binding):
        self.authority_calls.append((principal, binding))
        return True

    def observe(self, query):
        self.observations.append(query)
        return self.proof

    def admit(self, **changes):
        arguments = dict(principal=self.principal, binding=self.binding, receipt=self.receipt,
            current_authority=self.authority, observe_state=self.observe, now_ms=lambda: self.current_time)
        arguments.update(changes)
        return checkpoint.admit_settled_checkpoint(**arguments)

    def refused(self, code, **changes):
        with self.assertRaises(checkpoint.CheckpointAdmissionError) as error:
            self.admit(**changes)
        self.assertEqual(error.exception.code, code)
        self.assertNotIn("PRIVATE", str(error.exception))
        self.assertNotIn(self.principal.token_digest, str(error.exception))

    def test_bounded_detached_metadata_only_admission_and_live_checks(self):
        admitted = self.admit()
        self.assertEqual(admitted.query, self.proof.query)
        self.assertEqual(admitted.next_step, 3)
        self.assertEqual(admitted.deadline_at_ms, 31000)
        self.assertEqual(admitted.usage.charged_output, 1024)
        self.assertEqual(admitted.usage.tool_bytes, 65564)
        self.assertEqual(len(self.authority_calls), 2)
        self.assertEqual(len(self.observations), 1)
        self.assertIsNot(admitted.budget, self.binding.budget)
        self.assertIsNot(admitted.usage, self.receipt.usage)
        for forbidden in ("resume", "execute", "read_range", "locations", "seen", "messages", "authorize"):
            self.assertFalse(hasattr(admitted, forbidden))
        self.assertNotIn(self.principal.token_digest, repr(admitted))

    def test_missing_concrete_application_ports_never_admit_from_receipt_alone(self):
        for port in ("current_authority", "observe_state", "now_ms"):
            self.refused("unavailable", **{port: None})
        self.assertEqual(self.observations, [])

    def test_foreign_or_changed_scope_cannot_re_adopt_old_checkpoint(self):
        foreign = PrincipalContext(uuid4(), "e" * 64)
        self.refused("forbidden", principal=foreign)
        changes = [{"operation_id": uuid4()}, {"case_id": uuid4()}, {"case_revision": 8},
            {"profile_id": uuid4()}, {"profile_revision": 4}, {"prompt_sha256": "f" * 64},
            {"tools_sha256": "f" * 64}, {"adapter_sha256": "f" * 64}, {"policy_sha256": "f" * 64},
            {"budget": self.binding.budget.model_copy(update={"calls": 4})},
            {"selection": (replace(self.binding.selection[0], revision=9), self.binding.selection[1])},
            {"deadline_at_ms": 30000}]
        for change in changes:
            with self.subTest(change=change):
                self.refused("stale_checkpoint", binding=replace(self.binding, **change))
        self.assertEqual(self.authority_calls, [])
        self.assertEqual(self.observations, [])

    def test_foreign_head_operation_step_receipt_state_or_generation_refused(self):
        changes = ({"checkpoint_id": uuid4()}, {"generation": 2}, {"state_reference": uuid4()},
            {"state_sha256": "d" * 64}, {"usage": replace(self.receipt.usage, tool_bytes=1)})
        for change in changes:
            with self.subTest(change=change):
                self.refused("stale_checkpoint", receipt=replace(self.receipt, **change))
        self.proof = replace(self.proof, head_generation=2)
        self.refused("stale_checkpoint")
        self.proof = replace(self.proof, head_generation=1, head_checkpoint_id=uuid4())
        self.refused("stale_checkpoint")

    def test_inflight_unknown_unresolved_and_canceled_receipts_never_observe(self):
        for state in ("in_flight", "unresolved", "canceled", "unknown"):
            self.refused("not_settled", receipt=replace(self.receipt, settlement=state))
        self.assertEqual(self.observations, [])

    def test_unsettled_live_state_and_non_boolean_cancel_fail_closed(self):
        original = self.proof
        for changes in ({"settlement": "unknown"}, {"settlement": "in_flight"}, {"in_flight": 1},
            {"unresolved": 1}, {"in_flight": False}, {"canceled": True}, {"canceled": None}, {"canceled": 0}):
            self.proof = replace(original, **changes)
            self.refused("not_settled")

    def test_unknown_measurement_preserves_reservation_but_is_not_unknown_settlement(self):
        usage = replace(self.receipt.usage, input_tokens=Measurement(provenance="PRIVATE original provenance"),
                        output_tokens=Measurement(provenance="absent"))
        self.receipt = replace(self.receipt, usage=usage)
        self.proof = replace(self.proof, query=replace(self.proof.query,
            receipt_sha256=checkpoint.receipt_digest(self.receipt)))
        admitted = self.admit()
        self.assertIsNone(admitted.usage.input_tokens.value)
        self.assertEqual(admitted.usage.known_input_subtotal, 70)
        self.assertEqual(admitted.usage.charged_input, 2000)
        self.assertEqual(admitted.usage.charged_output, 1024)
        self.assertNotIn("PRIVATE", repr(admitted))

    def test_no_budget_or_deadline_reset_and_clock_strictness(self):
        for usage in (replace(self.receipt.usage, calls=3), replace(self.receipt.usage, charged_output=1536),
                      replace(self.receipt.usage, tool_bytes=65565)):
            self.refused("budget", receipt=replace(self.receipt, usage=usage))
        for now in (31000, 999, True, None):
            self.current_time = now
            self.refused("expired")
        self.current_time = 2000
        def delayed(query):
            self.current_time = 31000
            return self.observe(query)
        self.refused("expired", observe_state=delayed)

    def test_fresh_authority_exact_true_and_post_observation_revocation(self):
        for callback in (lambda *args: False, lambda *args: 1):
            self.refused("forbidden", current_authority=callback)
        def failed(*args):
            raise RuntimeError("PRIVATE authority failure")
        self.refused("forbidden", current_authority=failed)
        decisions = iter((True, False))
        self.refused("forbidden", current_authority=lambda *args: next(decisions))
        self.assertEqual(len(self.observations), 1)

    def test_corrupt_missing_app_proof_and_raw_errors_are_fixed(self):
        def failed(query):
            raise RuntimeError("PRIVATE body or state-store path")
        self.refused("unavailable", observe_state=failed)
        self.refused("unavailable", observe_state=lambda query: None)
        self.proof = replace(self.proof, query=replace(self.proof.query, step=True))
        self.refused("unavailable")

    def test_callback_errors_cannot_forge_trusted_taxonomy_or_retain_diagnostics(self):
        class ForgedSubclass(checkpoint.CheckpointAdmissionError):
            def __str__(self):
                raise AssertionError("Callback diagnostics must never be inspected")
        forged = checkpoint.CheckpointAdmissionError("forbidden")
        forged.code = "PRIVATE forged code"
        forged.args = ("PRIVATE forged message",)
        failures = [RuntimeError("PRIVATE raw callback failure"),
                    checkpoint.CheckpointAdmissionError("stale_checkpoint"), forged,
                    ForgedSubclass("not_settled")]
        for failure in failures:
            failure.add_note("PRIVATE callback note")
            failure.diagnostics = "PRIVATE callback diagnostics"
            def callback(query):
                raise failure
            with self.subTest(kind=type(failure).__name__):
                with self.assertRaises(checkpoint.CheckpointAdmissionError) as error:
                    self.admit(observe_state=callback)
                refusal = error.exception
                self.assertIs(type(refusal), checkpoint.CheckpointAdmissionError)
                self.assertIsNot(refusal, failure)
                self.assertEqual(refusal.code, "unavailable")
                self.assertEqual(refusal.args, ("Application-owned continuation proof unavailable.",))
                self.assertIsNone(refusal.__context__)
                self.assertIsNone(refusal.__cause__)
                self.assertFalse(hasattr(refusal, "__notes__"))
                self.assertFalse(hasattr(refusal, "diagnostics"))

    def test_strict_metadata_and_usage_invariants_before_ports(self):
        for changes in ({"step": True}, {"generation": 0}, {"state_reference": "PRIVATE path"},
            {"state_sha256": "G" * 64}, {"usage": replace(self.receipt.usage, charged_input=1)},
            {"usage": replace(self.receipt.usage, known_output_subtotal=999)}):
            self.refused("invalid_metadata", receipt=replace(self.receipt, **changes))
        self.refused("invalid_metadata", binding=replace(self.binding, selection=self.binding.selection * 17))
        self.refused("invalid_metadata", binding=replace(self.binding, deadline_at_ms=99999))
        self.assertEqual(self.authority_calls, [])
        self.assertEqual(self.observations, [])

    def test_returned_proof_copy_hooks_and_colliding_keys_cannot_forge_errors(self):
        class Forged(checkpoint.CheckpointAdmissionError):
            pass
        failures = [checkpoint.CheckpointAdmissionError("stale_checkpoint"), Forged("not_settled")]
        for failure in failures:
            failure.code = "PRIVATE forged returned-proof code"
            failure.args = ("PRIVATE forged returned-proof message",)
            failure.add_note("PRIVATE returned-proof note")
            failure.diagnostics = "PRIVATE returned-proof diagnostics"
            hooks = []
            class ExplosiveDict(dict):
                def copy(self):
                    hooks.append("copy")
                    raise failure
            class CollidingKey:
                def __hash__(self):
                    return hash("query")
                def __eq__(self, other):
                    hooks.append("equality")
                    raise failure
            for kind in ("observation_dict", "query_dict", "colliding_key"):
                proof = replace(self.proof, query=replace(self.proof.query))
                if kind == "observation_dict":
                    object.__setattr__(proof, "__dict__", ExplosiveDict(vars(proof)))
                elif kind == "query_dict":
                    object.__setattr__(proof.query, "__dict__", ExplosiveDict(vars(proof.query)))
                else:
                    mapping = {key: value for key, value in vars(proof).items() if key != "query"}
                    mapping[CollidingKey()] = proof.query
                    object.__setattr__(proof, "__dict__", mapping)
                with self.subTest(kind=kind, exception=type(failure).__name__):
                    with self.assertRaises(checkpoint.CheckpointAdmissionError) as caught:
                        self.admit(observe_state=lambda query: proof)
                    refusal = caught.exception
                    self.assertIs(type(refusal), checkpoint.CheckpointAdmissionError)
                    self.assertIsNot(refusal, failure)
                    self.assertEqual(refusal.code, "unavailable")
                    self.assertEqual(refusal.args, ("Application-owned continuation proof unavailable.",))
                    self.assertIsNone(refusal.__context__)
                    self.assertIsNone(refusal.__cause__)
                    self.assertFalse(hasattr(refusal, "__notes__"))
                    self.assertFalse(hasattr(refusal, "diagnostics"))
                    self.assertEqual(hooks, [])

    def test_genuine_returned_proof_verdicts_are_fresh_and_separate(self):
        for proof, code in ((replace(self.proof, head_generation=2), "stale_checkpoint"),
                            (replace(self.proof, settlement="unresolved"), "not_settled")):
            with self.assertRaises(checkpoint.CheckpointAdmissionError) as caught:
                self.admit(observe_state=lambda query: proof)
            self.assertEqual(caught.exception.code, code)
            self.assertIsNone(caught.exception.__context__)
            self.assertIsNone(caught.exception.__cause__)

    def test_callback_argument_and_late_proof_mutation_cannot_redirect_projection(self):
        calls = []
        def mutable(principal, binding):
            calls.append(1)
            object.__setattr__(binding, "case_id", uuid4())
            if len(calls) == 2:
                object.__setattr__(self.proof.query, "step", 15)
            return True
        admitted = self.admit(current_authority=mutable)
        self.assertEqual(admitted.query.step, 2)
        self.assertEqual(admitted.next_step, 3)
        self.assertEqual(checkpoint.binding_digest(self.binding), self.receipt.binding_sha256)

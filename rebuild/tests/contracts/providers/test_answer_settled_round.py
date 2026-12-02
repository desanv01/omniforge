"""The real answer driver and its real internal round; synthetic ports only."""
from copy import deepcopy
from dataclasses import fields, replace
import hashlib
import importlib
import json
import unittest
from unittest.mock import patch
from uuid import uuid4

from adapters.models.contracts import Budget, Location, Profile, ReadOnlyContext
from adapters.models.deepseek import ProviderFailure
from adapters.models.mock import ScriptedMock, final_round, tool_round
from adapters.secrets.store import CredentialRef, SecretStoreError, SecretValue

module = importlib.import_module("services.api.providers.answer")


class Store:
    def __init__(self):
        self.values = []
    def get(self, reference):
        value = SecretValue(b"unused-synthetic-step-secret")
        self.values.append(value)
        return value


class TranscriptTransport(ScriptedMock):
    def __init__(self, rounds):
        super().__init__(rounds)
        self.payloads = []
    def complete(self, profile, secret, payload, timeout):
        self.payloads.append(deepcopy(payload))
        return super().complete(profile, secret, payload, timeout)


class AnswerSettledRoundTests(unittest.TestCase):
    def setUp(self):
        self.raw = b"abcdefgh"
        self.location = Location(id=uuid4(), association_id=uuid4(), artifact_id=uuid4(),
            sha256=hashlib.sha256(self.raw).hexdigest(), start_byte=1, end_byte=5)
        self.profile = Profile(uuid4(), 1, "https://api.deepseek.com/chat/completions", "synthetic-model",
                               CredentialRef.new(testing=True))
        self.allowed, self.canceled, self.now = True, False, 0
        self.reads = []
        def read(*args):
            self.reads.append(args)
            return self.raw[1:5]
        self.context = ReadOnlyContext(uuid4(), "fixture-policy-v1", "Exact supplied bytes only", (self.location,), read,
            lambda profile: self.allowed and profile == self.profile, lambda: self.canceled)
        self.budget = Budget(calls=3, input_tokens=100000, output_tokens=1536, wall_seconds=5, tool_bytes=32)
        self.store = Store()

    def state(self):
        return module._AnswerRoundState(started=self.now)

    def step(self, state, transport, **changes):
        options = dict(context=self.context, profile=self.profile, budget=self.budget, store=self.store,
                       transport=transport, clock=lambda: self.now)
        options.update(changes)
        return module._advance_answer_round(state, **options)

    def assert_cleared(self):
        for value in self.store.values:
            with self.assertRaises(SecretStoreError):
                value.reveal()

    def test_public_answer_drives_the_real_shared_round_primitive(self):
        transport = TranscriptTransport([tool_round(self.location), final_round(self.location)])
        original = module._advance_answer_round
        calls = []
        def observe(state, *args, **kwargs):
            calls.append(state)
            return original(state, *args, **kwargs)
        with patch.object(module, "_advance_answer_round", observe):
            result = module.answer(self.context, self.profile, self.budget, store=self.store,
                                   transport=transport, clock=lambda: self.now)
        self.assertIsNone(result.error)
        self.assertEqual(len(calls), 2)
        self.assertIs(calls[0], calls[1])
        self.assertEqual((transport.calls, len(self.reads)), (2, 1))
        self.assert_cleared()

    def test_cut_after_real_tool_round_then_continue_matches_driver_exactly(self):
        first = tool_round(self.location)
        first["choices"][0]["message"]["reasoning_content"] = "synthetic-reasoning"
        trace = [first, final_round(self.location)]
        state, transport = self.state(), TranscriptTransport(deepcopy(trace))
        self.assertIsNone(self.step(state, transport))
        charged = (state.charged_input, state.charged_output, state.reserved_input, state.reserved_output)
        self.assertEqual((state.calls, state.tool_bytes, len(self.reads)), (1, 4, 1))
        self.assertEqual((state.inputs, state.outputs), ((30,), (20,)))
        self.assertEqual(state.seen, (self.location.id,))
        messages = json.loads(state.transcript_json)
        self.assertEqual([m["role"] for m in messages], ["system", "user", "assistant", "tool"])
        self.assertEqual(messages[2]["reasoning_content"], "synthetic-reasoning")
        self.assertFalse(state.in_progress)
        self.assertIsNone(state.terminal)
        self.assert_cleared()
        # Returning from the first call is the cut. Later advance uses the same
        # app-owned data, original start and fresh explicit live dependencies.
        self.now = 1
        resumed = self.step(state, transport)
        self.assertIsNone(resumed.error)
        self.assertEqual((transport.calls, len(self.reads)), (2, 1))
        self.assertEqual(resumed.usage.input_tokens.value, 70)
        self.assertEqual(resumed.usage.output_tokens.value, 45)
        self.assertGreater(state.charged_input, charged[0])
        self.assertEqual(state.charged_output, charged[1] + 512)
        self.reads.clear()
        baseline = TranscriptTransport(deepcopy(trace))
        self.now = 0
        expected = module.answer(self.context, self.profile, self.budget, store=Store(), transport=baseline,
                                 clock=lambda: self.now)
        self.assertEqual(resumed, expected)
        self.assertEqual(transport.payloads, baseline.payloads)

    def test_cut_settles_every_nested_read_only_tool_and_full_usage(self):
        response = tool_round(self.location)
        extra = deepcopy(response["choices"][0]["message"]["tool_calls"][0])
        extra["id"] = "read-2"
        response["choices"][0]["message"]["tool_calls"].append(extra)
        state, transport = self.state(), TranscriptTransport([response])
        self.assertIsNone(self.step(state, transport))
        self.assertEqual((transport.calls, state.calls, state.tool_bytes, len(self.reads)), (1, 1, 8, 2))
        self.assertEqual([m["tool_call_id"] for m in json.loads(state.transcript_json) if m["role"] == "tool"],
                         ["read-1", "read-2"])
        self.assertEqual(state.charged_output, 512)
        self.assert_cleared()

    def test_revocation_original_deadline_and_cancellation_stop_before_next_call(self):
        for stop, code in (("revoke", "forbidden"), ("expire", "provider_timeout"), ("cancel", "canceled")):
            self.allowed, self.canceled, self.now = True, False, 0
            state = self.state()
            transport = TranscriptTransport([tool_round(self.location), final_round(self.location)])
            self.assertIsNone(self.step(state, transport))
            reservations = (state.charged_input, state.charged_output, state.tool_bytes)
            previous_secrets = len(self.store.values)
            if stop == "revoke":
                self.allowed = False
            elif stop == "expire":
                self.now = 5
            else:
                self.canceled = True
            result = self.step(state, transport)
            self.assertEqual(result.error, code)
            self.assertIsNone(result.answer)
            self.assertEqual((state.calls, transport.calls), (1, 1))
            self.assertEqual(len(self.store.values), previous_secrets)
            self.assertEqual((state.charged_input, state.charged_output, state.tool_bytes), reservations)

    def test_revoked_during_read_never_reports_a_settled_continuation(self):
        def revoke(*args):
            self.allowed = False
            return self.raw[1:5]
        state, transport = self.state(), TranscriptTransport([tool_round(self.location)])
        result = self.step(state, transport, context=replace(self.context, read_range=revoke))
        self.assertEqual(result.error, "forbidden")
        self.assertIsNone(state.transcript_json)
        self.assertIsNone(result.answer)
        self.assertEqual((state.calls, state.tool_bytes), (1, 4))
        self.assert_cleared()

    def test_cut_rechecks_after_transcript_snapshot_before_releasing_state(self):
        original = module._round_transcript
        for kind, code in (("revoke", "forbidden"), ("expire", "provider_timeout")):
            self.allowed, self.now = True, 0
            def snapshot(messages, budget):
                wire = original(messages, budget)
                if kind == "revoke":
                    self.allowed = False
                else:
                    self.now = 5
                return wire
            state, transport = self.state(), TranscriptTransport([tool_round(self.location)])
            with patch.object(module, "_round_transcript", snapshot):
                result = self.step(state, transport)
            self.assertEqual(result.error, code)
            self.assertIsNone(state.transcript_json)
            self.assertIsNone(state.binding_sha256)
            self.assertEqual((state.calls, state.tool_bytes), (1, 4))
            self.assert_cleared()

    def test_unknown_and_overrun_usage_keep_charges_across_cut(self):
        first = tool_round(self.location)
        del first["usage"]
        state, transport = self.state(), TranscriptTransport([first, final_round(self.location)])
        self.assertIsNone(self.step(state, transport))
        reservation = state.charged_input
        self.assertEqual((state.inputs, state.outputs), ((None,), (None,)))
        result = self.step(state, transport)
        self.assertEqual(result.usage.input_tokens.state, "unknown")
        self.assertIsNone(result.usage.input_tokens.value)
        self.assertEqual(result.usage.known_input_subtotal, 40)
        self.assertGreater(result.usage.charged_input, reservation)
        self.assertEqual(result.usage.charged_output, 1024)
        overrun = tool_round(self.location)
        overrun["usage"]["completion_tokens"] = 1100
        state, transport = self.state(), TranscriptTransport([overrun, final_round(self.location)])
        self.assertIsNone(self.step(state, transport))
        result = self.step(state, transport)
        self.assertEqual(transport.payloads[1]["max_tokens"], 436)
        self.assertEqual((result.usage.charged_output, result.usage.reserved_output), (1536, 948))

    def test_changed_case_profile_budget_or_read_provenance_cannot_re_adopt_state(self):
        for changes in ({"context": replace(self.context, case_id=uuid4())},
                        {"profile": replace(self.profile, revision=2)},
                        {"budget": self.budget.model_copy(update={"calls": 4})},
                        {"context": replace(self.context, locations=())}):
            state, transport = self.state(), TranscriptTransport([tool_round(self.location)])
            self.assertIsNone(self.step(state, transport))
            before = len(self.store.values)
            self.assertEqual(self.step(state, transport, **changes).error, "forbidden")
            self.assertEqual((transport.calls, len(self.store.values)), (1, before))

    def test_state_is_data_only_bounded_and_no_failure_retry(self):
        state, transport = self.state(), TranscriptTransport([tool_round(self.location), ProviderFailure("provider_timeout")])
        self.assertIsNone(self.step(state, transport))
        self.assertLessEqual(len(state.transcript_json.encode("ascii")), self.budget.input_tokens)
        for field in fields(state):
            value = getattr(state, field.name)
            self.assertFalse(callable(value))
            self.assertTrue(value is None or type(value) in (int, float, bool, str, tuple))
        self.assertNotIn(self.profile.credential_ref.value, state.transcript_json)
        result = self.step(state, transport)
        self.assertEqual(result.error, "provider_timeout")
        self.assertEqual(result.usage.input_tokens.state, "unknown")
        self.assertEqual(state.calls, 2)
        self.assertIs(self.step(state, transport), result)
        self.assertEqual(transport.calls, 2)
        self.assert_cleared()

    def test_propagated_interruption_is_not_a_resumable_settled_cut(self):
        class Interrupted(BaseException):
            pass
        class InterruptingTransport:
            calls = 0
            def complete(self, *args):
                self.calls += 1
                raise Interrupted()
        state, transport = self.state(), InterruptingTransport()
        with self.assertRaises(Interrupted):
            self.step(state, transport)
        self.assertTrue(state.unsettled)
        self.assertFalse(state.in_progress)
        self.assertEqual((state.calls, state.inputs, state.outputs), (1, (None,), (None,)))
        self.assertIsNone(state.transcript_json)
        self.assertIsNone(state.terminal)
        self.assert_cleared()
        with self.assertRaises(ValueError):
            self.step(state, transport)
        self.assertEqual(transport.calls, 1)

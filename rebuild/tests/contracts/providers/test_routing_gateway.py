"""Gateway routing with scripted transports and inert credentials, never network."""
from dataclasses import replace
import unittest
from uuid import uuid4

from adapters.models.contracts import Budget, Profile, ReadOnlyContext
from adapters.models.deepseek import ProviderFailure
from adapters.models.routing_gateway import Destination, FallbackRule, RolePlan, RoutingGateway, RoutingPolicy
from adapters.models import routing_gateway as gateway_module
from adapters.secrets.store import CredentialRef, SecretStoreError, SecretValue


def response(input_tokens=10, output_tokens=5):
    return {"choices": [{"finish_reason": "stop", "message": {"role": "assistant", "content": "PRIVATE_RESPONSE"}}],
            "usage": {"prompt_tokens": input_tokens, "completion_tokens": output_tokens}}


class Script:
    def __init__(self, action):
        self.action, self.calls = action, []

    def complete(self, profile, secret, payload, timeout):
        self.calls.append((profile, secret, payload, timeout))
        if isinstance(self.action, BaseException):
            raise self.action
        return self.action(profile, secret, payload, timeout) if callable(self.action) else self.action


class Store:
    def __init__(self):
        self.refs, self.values, self.hook = [], [], lambda: None

    def get(self, ref):
        self.refs.append(ref)
        self.hook()
        secret = SecretValue(b"SYNTHETIC_SECRET")
        self.values.append(secret)
        return secret


class GatewayTests(unittest.TestCase):
    def test_terminal_provider_errors_remain_terminal_at_local_deadline(self):
        for code in ("provider_auth", "canceled", "invalid_schema", "forbidden", "credential_missing", "budget"):
            self.t, self.store = 0, Store()
            def terminal(*args):
                self.t = 3  # exact attempt deadline; global deadline is10
                raise ProviderFailure(code)
            gateway, scripts = self.gateway([terminal, response()])
            result = self.run_gateway(gateway)
            with self.subTest(code=code):
                self.assertEqual(result.error, code)
                self.assertEqual(result.attempts[0].error, code)
                self.assertEqual(result.attempts[0].status, "final")
                self.assertEqual(result.usage.calls, 1)
                self.assertEqual(len(self.store.refs), 1)
                self.assertEqual(len(scripts[0].calls), 1)
                self.assertFalse(scripts[1].calls)
                self.assert_cleared()

    def test_pending_attempt_published_before_port_and_finalized_once(self):
        observed = []
        def action(*args):
            pending = gateway.last_result
            observed.append(pending)
            self.assertEqual(pending.stop_reason, "in_progress")
            self.assertEqual(len(pending.attempts), 1)
            self.assertEqual(pending.attempts[0].status, "pending")
            self.assertTrue(pending.attempts[0].dispatched)
            self.assertEqual(pending.usage.calls, 1)
            self.assertEqual(pending.usage.input_tokens.state, "unknown")
            self.assertEqual(pending.usage.output_tokens.state, "unknown")
            self.assertGreater(pending.usage.reserved_input, 1024)
            self.assertEqual(pending.usage.charged_input, pending.usage.reserved_input)
            self.assertEqual(pending.usage.charged_output, 100)
            return response(22, 11)
        gateway, scripts = self.gateway([action, response()])
        result = self.run_gateway(gateway)
        self.assertEqual(result.stop_reason, "succeeded")
        self.assertEqual(len(result.attempts), 1)
        self.assertEqual(result.attempts[0].ordinal, observed[0].attempts[0].ordinal)
        self.assertEqual(result.attempts[0].status, "final")
        self.assertEqual(result.usage.input_tokens.value, 22)
        self.assertEqual(result.usage.output_tokens.value, 11)
        self.assertEqual(result.usage.charged_input, observed[0].usage.charged_input)
        self.assertFalse(scripts[1].calls)

    def test_post_return_cleanup_or_usage_control_retains_pending_reservations(self):
        for stage in ("cleanup", "usage"):
            self.store = Store()
            gateway, scripts = self.gateway([response(22, 11), response()])
            original_clear, original_usage = SecretValue.clear, gateway_module._usage
            def interrupted_clear(secret):
                original_clear(secret)
                raise KeyboardInterrupt()
            def interrupted_usage(dispatched=False, reserve=0, maximum=0, response=None):
                if response is not None:
                    raise KeyboardInterrupt()
                return original_usage(dispatched, reserve, maximum, response)
            try:
                if stage == "cleanup":
                    SecretValue.clear = interrupted_clear
                else:
                    gateway_module._usage = interrupted_usage
                with self.subTest(stage=stage), self.assertRaises(KeyboardInterrupt):
                    self.run_gateway(gateway)
            finally:
                SecretValue.clear, gateway_module._usage = original_clear, original_usage
            result = gateway.last_result
            self.assertEqual(result.stop_reason, "interrupted")
            self.assertEqual(result.usage.calls, 1)
            self.assertEqual(len(result.attempts), 1)
            self.assertEqual(result.attempts[0].status, "pending")
            self.assertEqual(result.usage.input_tokens.state, "unknown")
            self.assertEqual(result.usage.output_tokens.state, "unknown")
            self.assertGreater(result.usage.reserved_input, 1024)
            self.assertEqual(result.usage.charged_input, result.usage.reserved_input)
            self.assertEqual(result.usage.charged_output, 100)
            self.assertEqual(len(self.store.refs), 1)
            self.assertEqual(len(scripts[0].calls), 1)
            self.assertFalse(scripts[1].calls)
            self.assertFalse(gateway.running)
            self.assertIsNone(result.response)
            self.assert_cleared()

    def setUp(self):
        self.profiles = tuple(Profile(uuid4(), 1, "https://api.deepseek.com/chat/completions", "model-" + str(i),
                                      CredentialRef.new(testing=True)) for i in range(3))
        self.t = 0
        self.canceled = False
        self.revoked = set()
        self.authorized = []
        def authorize(profile):
            self.authorized.append(profile.id)
            return profile in self.profiles and profile.id not in self.revoked
        self.ctx = ReadOnlyContext(uuid4(), "fixture", "PRIVATE_OBJECTIVE", (), lambda *args: b"", authorize, lambda: self.canceled)
        self.budget = Budget(calls=3, input_tokens=20000, output_tokens=1536, wall_seconds=10, tool_bytes=0)
        self.payload = {"messages": [{"role": "user", "content": "PRIVATE_PROMPT"}], "max_tokens": 100}
        self.store = Store()

    def gateway(self, actions, *, domains=None, edges=True, attempts=3, per_attempt=3, local_cancel=None):
        scripts = tuple(Script(action) for action in actions)
        ids = tuple(profile.id for profile in self.profiles[:len(scripts)])
        policy = RoutingPolicy(roles=(RolePlan(role="investigator", profiles=ids),
                                     RolePlan(role="reviewer", profiles=(ids[-1],))),
                               fallbacks=tuple(FallbackRule(source=a, target=b, errors=("provider_unavailable", "provider_timeout", "provider_rate_limit"))
                                               for a, b in zip(ids, ids[1:])) if edges else (),
                               max_attempts=attempts, attempt_seconds=per_attempt)
        domains = domains or ("approved_case",) * len(ids)
        destinations = tuple(Destination(profile, script, domain, local_cancel or (lambda: False))
                             for profile, script, domain in zip(self.profiles, scripts, domains))
        return RoutingGateway(policy, destinations, clock=lambda: self.t), scripts

    def run_gateway(self, gateway, *, role="investigator", budget=None, payload=None):
        return gateway.complete(role, self.ctx, self.payload if payload is None else payload,
                                budget or self.budget, store=self.store)

    def assert_cleared(self):
        for value in self.store.values:
            with self.assertRaises(SecretStoreError):
                value.reveal()

    def test_role_selection_config_roundtrip_and_known_accounting(self):
        gateway, scripts = self.gateway([response(20, 10), response(30, 15)])
        restored = RoutingPolicy.model_validate_json(gateway.policy.model_dump_json())
        self.assertEqual(restored, gateway.policy)
        result = self.run_gateway(gateway, role="reviewer")
        self.assertEqual([len(script.calls) for script in scripts], [0, 1])
        self.assertEqual(result.selected_profile, self.profiles[1].id)
        self.assertEqual((result.usage.calls, result.usage.input_tokens.value, result.usage.output_tokens.value), (1, 30, 15))
        self.assertEqual(result.usage.cost.state, "unknown")
        self.assertEqual(scripts[1].calls[0][2]["model"], self.profiles[1].model)
        self.assertEqual(scripts[1].calls[0][3], 3)
        self.assertGreaterEqual(self.authorized.count(self.profiles[1].id), 3)
        self.assert_cleared()

    def test_induced_failure_explicit_fallback_retains_unknown_and_separate_secrets(self):
        gateway, scripts = self.gateway([ProviderFailure("provider_unavailable"), response(25, 7)])
        result = self.run_gateway(gateway)
        self.assertEqual([len(script.calls) for script in scripts], [1, 1])
        self.assertEqual([attempt.error for attempt in result.attempts], ["provider_unavailable", None])
        self.assertEqual(result.usage.calls, 2)
        self.assertEqual(result.usage.input_tokens.state, "unknown")
        self.assertIsNone(result.usage.input_tokens.value)
        self.assertEqual(result.usage.known_input_subtotal, 25)
        self.assertEqual(result.usage.known_output_subtotal, 7)
        self.assertEqual(result.usage.charged_input, result.usage.reserved_input)
        self.assertEqual(self.store.refs, [profile.credential_ref for profile in self.profiles[:2]])
        self.assertIsNot(scripts[0].calls[0][1], scripts[1].calls[0][1])
        self.assert_cleared()

    def test_fallback_requires_edge_and_matching_privacy_before_secret_or_port(self):
        for mode in ("edge", "privacy"):
            self.store = Store()
            gateway, scripts = self.gateway([ProviderFailure("provider_rate_limit"), response()], edges=mode != "edge",
                                             domains=("case_a", "case_b") if mode == "privacy" else None)
            result = self.run_gateway(gateway)
            self.assertEqual(result.stop_reason, "policy_denied" if mode == "edge" else "privacy_denied")
            self.assertEqual([attempt.dispatched for attempt in result.attempts], [True, False])
            self.assertEqual(len(self.store.refs), 1)
            self.assertEqual(len(scripts[1].calls), 0)

    def test_authority_before_retrieval_after_retrieval_and_after_call(self):
        for mode in ("before", "store", "after"):
            self.store, self.revoked = Store(), set()
            def action(*args):
                self.revoked.add(self.profiles[0].id)
                return response(32, 6)
            gateway, scripts = self.gateway([action if mode == "after" else response(), response()])
            if mode == "before":
                self.revoked.add(self.profiles[0].id)
            elif mode == "store":
                self.store.hook = lambda: self.revoked.add(self.profiles[0].id)
            result = self.run_gateway(gateway)
            self.assertEqual(result.error, "forbidden")
            self.assertIsNone(result.response)
            self.assertEqual(len(scripts[0].calls), int(mode == "after"))
            self.assertEqual(len(scripts[1].calls), 0)
            if mode == "after":
                self.assertEqual(result.usage.input_tokens.value, 32)
            self.assert_cleared()

    def test_global_and_per_attempt_cancellation_including_failed_port(self):
        for local, fails in ((False, False), (True, False), (False, True)):
            self.canceled = False
            stopped = [False]
            def action(*args):
                if local:
                    stopped[0] = True
                else:
                    self.canceled = True
                if fails:
                    raise ProviderFailure("provider_unavailable")
                return response(9, 2)
            gateway, scripts = self.gateway([action, response()], local_cancel=lambda: stopped[0])
            result = self.run_gateway(gateway)
            self.assertEqual(result.error, "canceled")
            self.assertIsNone(result.response)
            self.assertEqual(result.usage.calls, 1)
            self.assertEqual(len(scripts[1].calls), 0)
            self.assertEqual(result.usage.input_tokens.state, "unknown" if fails else "known")
            self.assert_cleared()

    def test_pre_cancellation_and_blocked_store_timeout_never_dispatch(self):
        for mode in ("canceled", "store"):
            self.store, self.canceled, self.t = Store(), mode == "canceled", 0
            gateway, scripts = self.gateway([response()])
            if mode == "store":
                self.store.hook = lambda: setattr(self, "t", 3)
            result = self.run_gateway(gateway)
            self.assertEqual(result.error, "canceled" if mode == "canceled" else "provider_timeout")
            self.assertEqual(result.usage.calls, 0)
            self.assertEqual(result.usage.input_tokens.value, 0)
            self.assertFalse(scripts[0].calls)
            self.assert_cleared()

    def test_attempt_deadline_allows_only_explicit_bounded_fallback(self):
        def slow(*args):
            self.t = 3
            return response(8, 4)
        gateway, scripts = self.gateway([slow, response()])
        result = self.run_gateway(gateway)
        self.assertEqual(result.attempts[0].error, "provider_timeout")
        self.assertEqual(result.stop_reason, "succeeded")
        self.assertEqual(scripts[1].calls[0][3], 3)
        self.assertEqual(result.usage.input_tokens.value, 18)

    def test_global_deadline_and_call_limit_cannot_buy_a_fallback(self):
        for mode in ("global", "calls", "policy"):
            self.t = 0
            def fail(*args):
                if mode == "global":
                    self.t = 10
                raise ProviderFailure("provider_unavailable")
            gateway, scripts = self.gateway([fail, response()], attempts=1 if mode == "policy" else 3)
            budget = self.budget.model_copy(update={"calls": 1}) if mode == "calls" else self.budget
            result = self.run_gateway(gateway, budget=budget)
            self.assertEqual(result.usage.calls, 1)
            self.assertEqual(len(scripts[1].calls), 0)
            self.assertEqual(result.error, "provider_timeout" if mode == "global" else "budget")

    def test_token_reservations_unknown_reports_overrun_and_malformed_response(self):
        for raw, expected in ((response(50000, 4), "budget"), ({"usage": {"prompt_tokens": 33}}, "invalid_schema")):
            gateway, scripts = self.gateway([raw, response()])
            result = self.run_gateway(gateway)
            self.assertEqual(result.error, expected)
            self.assertEqual(len(scripts[1].calls), 0)
            self.assertEqual(result.usage.known_input_subtotal, raw["usage"]["prompt_tokens"])
            self.assertGreater(result.usage.charged_input, 0)
        gateway, scripts = self.gateway([response(True, -1)])
        result = self.run_gateway(gateway)
        self.assertEqual(result.usage.input_tokens.state, "unknown")
        self.assertEqual(result.usage.output_tokens.state, "unknown")
        self.assertEqual(result.usage.charged_output, 100)

    def test_exhausted_token_budget_refuses_before_next_credential(self):
        gateway, scripts = self.gateway([ProviderFailure("provider_unavailable"), response()])
        budget = self.budget.model_copy(update={"output_tokens": 100})
        result = self.run_gateway(gateway, budget=budget)
        self.assertEqual(result.error, "budget")
        self.assertEqual(result.usage.calls, 1)
        self.assertEqual(len(self.store.refs), 1)
        self.assertFalse(scripts[1].calls)

    def test_nonretry_errors_and_payload_isolation_and_redacted_metadata(self):
        for code in ("provider_auth", "forbidden", "invalid_schema"):
            gateway, scripts = self.gateway([ProviderFailure(code), response()])
            result = self.run_gateway(gateway)
            self.assertEqual(result.error, code)
            self.assertFalse(scripts[1].calls)
        def mutate(profile, secret, payload, timeout):
            payload["messages"][0]["content"] = "ALTERED_BY_FIRST_PROVIDER"
            raise ProviderFailure("provider_unavailable")
        gateway, scripts = self.gateway([mutate, response()])
        result = self.run_gateway(gateway)
        self.assertEqual(scripts[1].calls[0][2]["messages"][0]["content"], "PRIVATE_PROMPT")
        self.assertEqual(self.payload["messages"][0]["content"], "PRIVATE_PROMPT")
        for marker in ("PRIVATE_PROMPT", "PRIVATE_OBJECTIVE", "PRIVATE_RESPONSE", "SYNTHETIC_SECRET", "api.deepseek.com", "wincred"):
            self.assertNotIn(marker, repr(result))

    def test_control_interruption_keeps_attempt_and_clears_secret(self):
        gateway, scripts = self.gateway([KeyboardInterrupt(), response()])
        with self.assertRaises(KeyboardInterrupt):
            self.run_gateway(gateway)
        self.assertEqual(gateway.last_result.stop_reason, "interrupted")
        self.assertEqual(gateway.last_result.usage.calls, 1)
        self.assertEqual(gateway.last_result.usage.input_tokens.state, "unknown")
        self.assertEqual(len(gateway.last_result.attempts), 1)
        self.assertFalse(gateway.running)
        self.assertFalse(scripts[1].calls)
        self.assert_cleared()

    def test_invalid_config_request_and_endpoint_fail_without_transport(self):
        gateway, scripts = self.gateway([response()])
        class ForgedRole:
            def __eq__(self, other):
                raise AssertionError("Non-string selector must not be compared")
        for role in ("unknown", True, ForgedRole()):
            result = self.run_gateway(gateway, role=role)
            self.assertEqual(result.error, "forbidden")
            self.assertEqual(result.usage.calls, 0)
        for raw in ({"messages": [], "stream": True}, {"messages": [], "endpoint": "PRIVATE"},
                    {"messages": [], "max_tokens": True}, {"messages": [{"content": "x" * 65537}]}):
            result = self.run_gateway(gateway, payload=raw)
            self.assertEqual(result.error, "invalid_schema")
            self.assertEqual(result.usage.calls, 0)
        with self.assertRaises(ProviderFailure):
            RoutingGateway(gateway.policy, (Destination(replace(self.profiles[0], endpoint="http://127.0.0.1:11434/api/chat"), scripts[0], "local"),))
        self.assertFalse(scripts[0].calls)
        self.assertFalse(self.store.refs)

    def test_credential_failure_and_reentry_are_not_hidden_provider_retries(self):
        gateway, scripts = self.gateway([response(), response()])
        def missing():
            raise SecretStoreError("missing")
        self.store.hook = missing
        result = self.run_gateway(gateway)
        self.assertEqual(result.error, "credential_missing")
        self.assertEqual(result.usage.calls, 0)
        self.store.hook = lambda: None
        def reenter(*args):
            with self.assertRaises(ProviderFailure):
                self.run_gateway(gateway)
            return response()
        scripts[0].action = reenter
        result = self.run_gateway(gateway)
        self.assertEqual(result.usage.calls, 1)
        self.assertEqual(len(scripts[0].calls), 1)
        self.assertEqual(result.stop_reason, "succeeded")


if __name__ == "__main__":
    unittest.main()

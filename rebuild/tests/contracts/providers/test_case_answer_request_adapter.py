"""Socket-free ASGI and direct async-generator fake-port lifecycle tests."""
from contextlib import contextmanager
from dataclasses import replace
import hashlib
from pathlib import Path
import unittest
from unittest.mock import patch
from uuid import uuid4

from fastapi import FastAPI
from fastapi.security import HTTPAuthorizationCredentials

from adapters.models.contracts import Budget, Profile
from adapters.models.mock import ScriptedMock
from adapters.secrets.store import CredentialRef
from services.api.errors import Problem
from services.api.providers import case_answer_request_adapter as adapter
from services.api.providers import case_answer_route as routes
from services.api.providers.case_answer_resolver import InvestigatorProfilePin, InvestigatorResolver
from services.api.providers.case_investigator import case_answer
from services.api.streams import PrincipalContext
from tests.contracts.providers import test_case_answer_route as http_harness
from tests.contracts.providers.test_case_answer_resolver import Engine
from tests.contracts.providers.test_case_investigator import FakeStore, final_round


def complete_inline(coroutine):
    try:
        coroutine.send(None)
    except StopIteration as done:
        return done.value
    else:
        coroutine.close()
        raise AssertionError("Unexpected asynchronous suspension")


class Fixture:
    def __init__(self):
        self.engine = Engine()
        self.case_id, self.association = self.engine.case, self.engine.association
        self.principal_context = PrincipalContext(self.engine.principal, self.engine.token_hash)
        self.root = Path.cwd() / "synthetic-unused-root"
        self.store = FakeStore()
        self.transport = ScriptedMock([final_round()])
        self.profile = Profile(self.engine.profile, 3, self.engine.row["endpoint"], self.engine.row["model"],
                               CredentialRef(self.engine.row["credential_ref"]))
        self.scheduled = 0
        pin = InvestigatorProfilePin(self.case_id, self.engine.profile, 3,
            Budget(calls=2, input_tokens=100000, output_tokens=1024, wall_seconds=5, tool_bytes=32))
        self.resolver = InvestigatorResolver(enabled=True, engine=self.engine, evidence_root=self.root,
            profile_pin=pin, store=self.store, transport=self.transport)
        async def existing_principal():
            return self.principal_context
        self.bindings = adapter.build_request_bindings(self.resolver, principal=existing_principal)

    def app(self, bound=True):
        app = FastAPI()
        app.include_router(routes.build_router(self.bindings if bound else None))
        return app


class CaseAnswerRequestAdapterTests(unittest.TestCase):
    def request(self, fixture, *, headers=None, body=None, raw=None):
        payload = {"expected_case_revision": 2, "association_ids": [str(fixture.association)]} if body is None else body
        return http_harness.CaseAnswerHTTPTests.request(self, fixture, body=payload, raw=raw,
            headers={"Authorization": "Bearer " + fixture.engine.token, **(headers or {})})

    def test_current_raw_bearer_actual_resolver_router_roundtrip_no_checkouts(self):
        fixture = Fixture()
        response = self.request(fixture)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["answer"]["outcome"], "insufficient_data")
        self.assertEqual(response.json()["usage"]["calls"], 1)
        self.assertEqual(fixture.engine.checkouts, 0)
        self.assertTrue(all(conn.closed for conn in fixture.engine.connections))
        self.assertEqual(fixture.scheduled, 1)
        self.assertNotIn(fixture.engine.token, response.text)
        self.assertNotIn(fixture.engine.token, repr(fixture.bindings))

    def test_missing_wrong_scheme_mismatched_digest_fail_before_persisted_checks(self):
        fixture = Fixture()
        for authorization in ("", "Basic synthetic", "Bearer wrong-synthetic-token", "Bearer " + "x" * 257):
            response = self.request(fixture, headers={"Authorization": authorization})
            self.assertEqual(response.status_code, 401)
            self.assertEqual(response.headers["www-authenticate"], "Bearer")
        self.assertEqual(fixture.engine.calls, [])
        self.assertEqual(fixture.store.values, [])

    def test_identity_remains_existing_authenticated_principal_not_header_input(self):
        fixture = Fixture()
        response = self.request(fixture, headers={"X-Principal-Id": str(uuid4())})
        self.assertEqual(response.status_code, 200)
        fixture.principal_context = PrincipalContext(uuid4(), fixture.engine.token_hash)
        response = self.request(fixture)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(fixture.engine.checkouts, 0)

    def test_disabled_policy_or_invalid_factory_never_dispatches(self):
        fixture = Fixture()
        with self.assertRaises(ValueError):
            adapter.build_request_bindings(object(), principal=lambda: fixture.principal_context)
        fixture.bindings = adapter.build_request_bindings(InvestigatorResolver(), principal=lambda: fixture.principal_context)
        # Use an async existing identity port, so the socket-free harness has no
        # sync-dependency scheduling to simulate beyond the route's worker await.
        async def current():
            return fixture.principal_context
        fixture.bindings = adapter.build_request_bindings(InvestigatorResolver(), principal=current)
        response = self.request(fixture)
        self.assertEqual(response.status_code, 503)
        self.assertEqual(fixture.engine.calls, [])
        self.assertEqual(fixture.store.values, [])

    def test_two_live_scopes_are_isolated_and_close_independently(self):
        fixture = Fixture()
        token_a, token_b = "synthetic-request-a", "synthetic-request-b"
        a = PrincipalContext(uuid4(), hashlib.sha256(token_a.encode()).hexdigest())
        b = PrincipalContext(uuid4(), hashlib.sha256(token_b.encode()).hexdigest())
        dependency = fixture.bindings.principal
        gen_a = dependency(credentials=HTTPAuthorizationCredentials(scheme="Bearer", credentials=token_a), current=a)
        gen_b = dependency(credentials=HTTPAuthorizationCredentials(scheme="Bearer", credentials=token_b), current=b)
        scope_a, scope_b = complete_inline(gen_a.__anext__()), complete_inline(gen_b.__anext__())
        calls = []
        @contextmanager
        def exact_resolver(owner, principal, case_id, body, *, raw_bearer):
            self.assertIs(owner, fixture.resolver)
            self.assertEqual(hashlib.sha256(raw_bearer.encode()).hexdigest(), principal.token_digest)
            calls.append(principal.principal_id)  # Never retain raw bearer in test logs.
            with original(fixture.principal_context, fixture.case_id, request,
                          raw_bearer=fixture.engine.token) as template:
                yield replace(template, principal=principal)
        original = fixture.resolver.resolve_authorized
        request = routes.AnswerRequest(expected_case_revision=2, association_ids=[fixture.association])
        try:
            with patch.object(InvestigatorResolver, "resolve_authorized", exact_resolver):
                with scope_a.resolve(a, fixture.case_id, object()):
                    pass
                with scope_b.resolve(b, fixture.case_id, object()):
                    pass
                with self.assertRaises(Problem):
                    with scope_a.resolve(b, fixture.case_id, object()):
                        self.fail("Cross-request identity admitted")
                complete_inline(gen_a.aclose())
                with self.assertRaises(Problem):
                    with scope_a.resolve(a, fixture.case_id, object()):
                        self.fail("Closed request admitted")
                with scope_b.resolve(b, fixture.case_id, object()):
                    pass
        finally:
            complete_inline(gen_a.aclose())
            complete_inline(gen_b.aclose())
        self.assertEqual(calls, [a.principal_id, b.principal_id, b.principal_id])
        self.assertNotIn(token_a, repr(scope_a))
        self.assertNotIn(token_b, repr(scope_b))

    def open_scope(self, fixture):
        generator = fixture.bindings.principal(credentials=HTTPAuthorizationCredentials(
            scheme="Bearer", credentials=fixture.engine.token), current=fixture.principal_context)
        return generator, complete_inline(generator.__anext__())

    def test_outer_close_while_inner_entered_blocks_callbacks_dispatch_and_release(self):
        fixture = Fixture()
        gen_a, scope_a = self.open_scope(fixture)
        gen_b, scope_b = self.open_scope(fixture)
        request = routes.AnswerRequest(expected_case_revision=2, association_ids=[fixture.association])
        try:
            with scope_b.resolve(scope_b.principal, fixture.case_id, request) as other:
                with self.assertRaises(Problem) as released:
                    with scope_a.resolve(scope_a.principal, fixture.case_id, request) as admission:
                        self.assertTrue(admission.authorize())
                        complete_inline(gen_a.aclose())
                        observations = len(fixture.engine.calls)
                        self.assertFalse(admission.authorize())
                        self.assertFalse(admission.context.authorize_profile(admission.profile))
                        self.assertTrue(admission.context.canceled())
                        with self.assertRaises(Problem) as read:
                            admission.context.read_range(fixture.association, "unused", 0, 1)
                        self.assertEqual(read.exception.status, 401)
                        result = case_answer(admission.context, admission.profile, admission.budget,
                                             store=admission.store, transport=admission.transport)
                        self.assertEqual((result.error, result.usage.calls), ("forbidden", 0))
                        self.assertIsNone(result.answer)
                        self.assertEqual(fixture.store.values, [])
                        self.assertEqual(len(fixture.engine.calls), observations)
                self.assertEqual(released.exception.status, 401)
                self.assertTrue(other.authorize())
                result = case_answer(other.context, other.profile, other.budget,
                                     store=other.store, transport=other.transport)
                self.assertIsNone(result.error)
                self.assertEqual(result.usage.calls, 1)
        finally:
            complete_inline(gen_a.aclose())
            complete_inline(gen_b.aclose())
        self.assertEqual(fixture.engine.checkouts, 0)

    def test_outer_close_during_acquisition_never_yields_admission(self):
        fixture = Fixture()
        gen_a, scope_a = self.open_scope(fixture)
        gen_b, scope_b = self.open_scope(fixture)
        request = routes.AnswerRequest(expected_case_revision=2, association_ids=[fixture.association])
        original = InvestigatorResolver.resolve_authorized
        acquisitions = []
        @contextmanager
        def interleave(owner, *args, **kwargs):
            with original(owner, *args, **kwargs) as admission:
                if not acquisitions:
                    complete_inline(gen_a.aclose())
                acquisitions.append(1)
                yield admission
        try:
            with patch.object(InvestigatorResolver, "resolve_authorized", interleave):
                with self.assertRaises(Problem) as rejected:
                    with scope_a.resolve(scope_a.principal, fixture.case_id, request):
                        self.fail("Closed acquisition yielded an admission")
                self.assertEqual(rejected.exception.status, 401)
                self.assertEqual(fixture.engine.checkouts, 0)
                self.assertEqual(fixture.store.values, [])
                self.assertEqual(fixture.transport.calls, 0)
                with scope_b.resolve(scope_b.principal, fixture.case_id, request) as other:
                    self.assertTrue(other.authorize())
        finally:
            complete_inline(gen_a.aclose())
            complete_inline(gen_b.aclose())

    def test_outer_close_during_each_callback_discards_observation_or_bytes(self):
        for kind in ("authorize", "profile", "read", "cancel"):
            fixture = Fixture()
            generator, scope = self.open_scope(fixture)
            request = routes.AnswerRequest(expected_case_revision=2, association_ids=[fixture.association])
            original = InvestigatorResolver.resolve_authorized
            @contextmanager
            def interleave(owner, *args, **kwargs):
                with original(owner, *args, **kwargs) as admission:
                    def closes(*args):
                        complete_inline(generator.aclose())
                        return b"private discarded bytes" if kind == "read" else False if kind == "cancel" else True
                    if kind == "authorize":
                        admission = replace(admission, authorize=closes)
                    else:
                        field = {"profile": "authorize_profile", "read": "read_range", "cancel": "canceled"}[kind]
                        admission = replace(admission, context=replace(admission.context, **{field: closes}))
                    yield admission
            try:
                with patch.object(InvestigatorResolver, "resolve_authorized", interleave):
                    with self.assertRaises(Problem) as released:
                        with scope.resolve(scope.principal, fixture.case_id, request) as admission:
                            if kind == "authorize":
                                self.assertFalse(admission.authorize())
                            elif kind == "profile":
                                self.assertFalse(admission.context.authorize_profile(admission.profile))
                            elif kind == "cancel":
                                self.assertTrue(admission.context.canceled())
                            else:
                                with self.assertRaises(Problem) as rejected:
                                    admission.context.read_range(fixture.association, "unused", 0, 1)
                                self.assertEqual(rejected.exception.status, 401)
                            self.assertEqual(fixture.store.values, [])
                            self.assertEqual(fixture.transport.calls, 0)
                    self.assertEqual(released.exception.status, 401)
            finally:
                complete_inline(generator.aclose())

    def test_dependency_cleanup_on_success_bad_body_and_resolution_error(self):
        for kind in ("success", "body", "resolver"):
            fixture, scopes = Fixture(), []
            original = routes.CaseAnswerRequestScope
            def capture(*args):
                scope = original(*args)
                scopes.append(scope)
                return scope
            if kind == "resolver":
                fixture.engine.row["enabled"] = False
            with patch.object(adapter, "CaseAnswerRequestScope", capture):
                response = self.request(fixture, raw=b"[]" if kind == "body" else None)
            self.assertEqual(response.status_code, {"success": 200, "body": 422, "resolver": 404}[kind])
            self.assertEqual(len(scopes), 1)
            with self.assertRaises(Problem) as denied:
                with scopes[0].resolve(scopes[0].principal, fixture.case_id, object()):
                    self.fail("Request scope survived response")
            self.assertEqual(denied.exception.status, 401)
            self.assertEqual(fixture.engine.checkouts, 0)

    def test_final_current_authority_prevents_response_after_provider_revocation(self):
        fixture = Fixture()
        class Revoke(ScriptedMock):
            def complete(self, *args):
                self_test.assertEqual(fixture.engine.checkouts, 0)
                result = super().complete(*args)
                fixture.engine.grant = False
                return result
        self_test = self
        fixture.transport = Revoke([final_round()])
        # Factory has already chosen its transport; choose a new explicit resolver
        # rather than changing transport or policy dynamically through the request.
        fixture.resolver = InvestigatorResolver(enabled=True, engine=fixture.engine, evidence_root=fixture.root,
            profile_pin=InvestigatorProfilePin(fixture.case_id, fixture.engine.profile, 3,
                Budget(calls=2, input_tokens=100000, output_tokens=1024, wall_seconds=5, tool_bytes=32)),
            store=fixture.store, transport=fixture.transport)
        async def current():
            return fixture.principal_context
        fixture.bindings = adapter.build_request_bindings(fixture.resolver, principal=current)
        response = self.request(fixture)
        self.assertEqual(response.status_code, 404)
        self.assertNotIn("answer", response.json())
        self.assertEqual(fixture.transport.calls, 1)

    def test_factory_and_openapi_are_inert_with_unchanged_closed_request(self):
        fixture = Fixture()
        schema = fixture.app().openapi()
        props = schema["paths"]["/api/v1/cases/{case_id}/investigator/answer"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"]
        self.assertEqual(set(props), {"expected_case_revision", "association_ids", "include_search", "include_artifacts"})
        self.assertEqual(fixture.engine.calls, [])
        self.assertEqual(fixture.store.values, [])

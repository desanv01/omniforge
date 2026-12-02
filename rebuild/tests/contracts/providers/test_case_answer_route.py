"""In-process HTTP, actual case_answer, fake trusted ports; no external IO."""
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import threading
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from fastapi import FastAPI
from starlette.exceptions import HTTPException

from adapters.models.contracts import Budget, Location, Profile, ReadOnlyContext
from adapters.models.mock import ScriptedMock, final_round, tool_round
from adapters.secrets.store import CredentialRef, SecretStoreError
from services.api.contracts import Case
from services.api.errors import Problem
from services.api.providers import case_answer_route as routes
from services.api.providers.answer import SEARCH_PAGE_BYTES
from services.api.providers.evidence_search import SelectedEvidence
from services.api.streams import PrincipalContext
from tests.contracts.providers.test_case_investigator import FakeStore, SearchEngine, search_round, final_round as insufficient_round

PRIVATE = "PRIVATE_ROUTER_SENTINEL"


class Fixture:
    def __init__(self):
        self.case_id, self.association = uuid4(), uuid4()
        self.principal_context = PrincipalContext(uuid4(), "a" * 64)
        now = datetime.now(timezone.utc)
        self.case = Case(id=self.case_id, revision=3, title="Synthetic", objective="Persisted synthetic objective",
            policy_profile_ref="local-read-only-v1", status="open", created_at=now, updated_at=now)
        self.raw = b"banana"
        self.digest = hashlib.sha256(self.raw).hexdigest()
        self.selection = (SelectedEvidence(self.association, 1, self.digest, len(self.raw)),)
        self.location = Location(id=uuid4(), association_id=self.association, artifact_id=uuid4(),
                                 sha256=self.digest, start_byte=0, end_byte=3)
        self.profile = Profile(uuid4(), 1, "https://api.deepseek.com/chat/completions", "synthetic", CredentialRef.new(testing=True))
        self.store, self.reads, self.ports = FakeStore(), [], []
        self.context = ReadOnlyContext(self.case_id, self.case.policy_profile_ref, self.case.objective,
            (self.location,), self.read, lambda profile: profile == self.profile, lambda: False)
        self.engine = SearchEngine(self.principal_context, self.case_id, self.association, self.digest, len(self.raw))
        self.transport = ScriptedMock([tool_round(self.location), final_round(self.location)])
        self.budget = Budget(calls=3, input_tokens=100000, output_tokens=1536, tool_bytes=SEARCH_PAGE_BYTES + 3, wall_seconds=5)
        self.allowed = True
        self.auth_error = self.resolve_error = None
        self.changes = {}
        self.loop_thread = None
        self.closed = False
        self.scheduled = 0
        self.root = Path.cwd() / "synthetic-unused-root"

    def read(self, association, digest, start, end):
        self.reads.append((association, digest, start, end))
        return self.raw[start:end]

    def principal(self):
        if self.auth_error:
            raise self.auth_error
        return self.principal_context

    def authorize(self):
        return self.allowed

    @contextmanager
    def resolve(self, principal, case_id, body):
        self.ports.append((principal, case_id, body, threading.get_ident()))
        if self.resolve_error:
            raise self.resolve_error
        admission = routes.CaseAnswerAdmission(principal=self.principal_context, case=self.case,
            selection=self.selection, context=self.context, profile=self.profile, budget=self.budget,
            store=self.store, transport=self.transport, authorize=self.authorize,
            search_engine=self.engine, evidence_root=self.root)
        try:
            yield replace(admission, **self.changes)
        finally:
            self.closed = True

    def app(self, bound=True):
        app = FastAPI()
        async def principal():
            return self.principal()
        app.include_router(routes.build_router(routes.CaseAnswerBindings(principal, self.resolve) if bound else None))
        return app


class CaseAnswerHTTPTests(unittest.TestCase):
    def request(self, fixture, *, body=None, raw=None, headers=None, case=None, bound=True):
        payload = {"expected_case_revision": 3, "association_ids": [str(fixture.association)]} if body is None else body
        content = raw if raw is not None else json.dumps(payload).encode()
        request_headers = {"content-type": "application/json", "content-length": str(len(content))}
        request_headers.update({key.lower(): value for key, value in (headers or {}).items()})
        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
            "scheme": "http", "path": f"/api/v1/cases/{case or fixture.case_id}/investigator/answer",
            "raw_path": b"/", "query_string": b"", "root_path": "", "client": ("in-process", 1),
            "server": ("in-process", 2), "state": {"request_id": str(UUID(int=909))},
            "headers": [(key.encode(), value.encode()) for key, value in request_headers.items()]}
        sent = []
        async def receive():
            return {"type": "http.request", "body": content, "more_body": False}
        async def send(message):
            sent.append(message)
        async def inline_worker(function, *args):
            fixture.scheduled += 1
            return function(*args)
        # No asyncio event-loop bootstrap or loopback socketpair is needed. All
        # ASGI receives/sends and the deliberately stubbed scheduling await finish
        # inline; any unexpected real suspension is a test failure.
        with patch("sqlalchemy.create_engine", side_effect=AssertionError("No engine creation")), patch(
                "services.api.settings.Settings.from_env", side_effect=AssertionError("No config lookup")), patch.object(
                routes, "run_in_threadpool", inline_worker):
            coroutine = fixture.app(bound)(scope, receive, send)
            try:
                coroutine.send(None)
            except StopIteration:
                pass
            else:
                coroutine.close()
                self.fail("Unexpected ASGI suspension")
        start = next(message for message in sent if message["type"] == "http.response.start")
        data = b"".join(message.get("body", b"") for message in sent if message["type"] == "http.response.body")
        class CapturedResponse:
            status_code = start["status"]
            text = data.decode()
            headers = {key.decode(): value.decode() for key, value in start["headers"]}
            def json(self):
                return json.loads(self.text)
        response = CapturedResponse()
        self.assertEqual(response.headers["cache-control"], "private, no-store")
        for private in (PRIVATE, str(fixture.root), fixture.principal_context.token_digest, fixture.profile.credential_ref.value):
            self.assertNotIn(private, response.text)
        if response.status_code != 200:
            self.assertEqual(response.json()["request_id"], str(UUID(int=909)))
            self.assertEqual(response.json()["details"], {})
        return response

    def test_real_composition_admitted_read_and_citation_redacted_usage(self):
        fixture = Fixture()
        response = self.request(fixture)
        self.assertEqual(response.status_code, 200)
        value = response.json()
        self.assertEqual(value["case_revision"], 3)
        self.assertEqual(value["answer"]["outcome"], "answered")
        self.assertEqual(value["usage"]["calls"], 2)
        self.assertEqual(value["usage"]["cost"], {"value": None, "state": "unknown"})
        self.assertNotIn("provenance", response.text)
        self.assertNotIn("profile", value)
        self.assertEqual(len(fixture.reads), 1)
        self.assertEqual(fixture.scheduled, 1)
        self.assertTrue(fixture.closed)
        for secret in fixture.store.values:
            with self.assertRaises(SecretStoreError):
                secret.reveal()

    def test_search_uses_real_composition_and_candidates_do_not_admit_reads(self):
        fixture = Fixture()
        fixture.context = replace(fixture.context, locations=())
        fixture.transport = ScriptedMock([search_round(), insufficient_round()])
        def bind_reader(engine, root, principal_id, case_id):
            self.assertEqual((engine, root, principal_id, case_id),
                (fixture.engine, fixture.root, fixture.principal_context.principal_id, fixture.case_id))
            return lambda *args: fixture.raw
        with patch("services.api.investigator_search.bind_read_range", side_effect=bind_reader):
            response = self.request(fixture, body={"expected_case_revision": 3,
                "association_ids": [str(fixture.association)], "include_search": True})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["answer"]["outcome"], "insufficient_data")
        self.assertEqual(response.json()["usage"]["tool_bytes"], SEARCH_PAGE_BYTES)
        self.assertEqual(fixture.context.locations, ())
        self.assertEqual(fixture.reads, [])
        self.assertEqual(fixture.engine.checkouts, 0)

    def test_closed_bounded_inputs_before_resolver_or_store(self):
        fixture = Fixture()
        good = {"expected_case_revision": 3, "association_ids": [str(fixture.association)]}
        variants = [{**good, name: value} for name, value in (("endpoint", "https://private.invalid"),
            ("profile", {}), ("credential", PRIVATE), ("objective", PRIVATE), ("principal_id", str(uuid4())),
            ("locations", []), ("budget", {}), ("include_search", 1), ("expected_case_revision", True))]
        variants += [{**good, "association_ids": [str(fixture.association)] * 2},
                     {**good, "association_ids": [str(uuid4()) for _ in range(33)]}]
        for body in variants:
            self.assertEqual(self.request(fixture, body=body).status_code, 422)
        for raw in (b'[]', b'null', b'{"expected_case_revision":3,"expected_case_revision":3,"association_ids":[]}',
                    b'{"x":NaN}', b'\xff', b'{} {}'):
            self.assertEqual(self.request(fixture, raw=raw).status_code, 422)
        self.assertEqual(fixture.ports, [])
        self.assertEqual(fixture.store.values, [])

    def test_media_and_request_size(self):
        fixture = Fixture()
        self.assertEqual(self.request(fixture, headers={"Content-Type": "text/plain"}).status_code, 415)
        self.assertEqual(self.request(fixture, raw=b" " * (routes.MAX_REQUEST_BYTES + 1)).status_code, 413)
        self.assertEqual(self.request(fixture, headers={"Content-Length": "private"}).status_code, 422)
        self.assertEqual(fixture.ports, [])

    def test_authentication_unbound_and_unknown_inaccessible_are_fixed(self):
        fixture = Fixture()
        self.assertEqual(self.request(fixture, bound=False).status_code, 503)
        fixture.auth_error = HTTPException(401, PRIVATE)
        response = self.request(fixture)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.headers["www-authenticate"], "Bearer")
        fixture.auth_error = None
        for status in (403, 404):
            fixture.resolve_error = Problem(status, PRIVATE, "not_found", PRIVATE)
            response = self.request(fixture)
            self.assertEqual(response.status_code, 404)
            self.assertEqual(response.json()["code"], "not_found")
        self.assertEqual(fixture.store.values, [])

    def test_persisted_revision_objective_scope_and_principal_are_pinned(self):
        fixture = Fixture()
        self.assertEqual(self.request(fixture, body={"expected_case_revision": 2,
            "association_ids": [str(fixture.association)]}).status_code, 409)
        for changes in ({"principal": PrincipalContext(uuid4(), "b" * 64)},
            {"selection": ()}, {"selection": (replace(fixture.selection[0], revision=True),)},
            {"context": replace(fixture.context, objective=PRIVATE)},
            {"context": replace(fixture.context, case_id=uuid4())},
            {"context": replace(fixture.context, policy_version=PRIVATE)},
            {"selection": (replace(fixture.selection[0], sha256="b" * 64),)}):
            fixture.changes = changes
            self.assertEqual(self.request(fixture).status_code, 404)
        self.assertEqual(fixture.store.values, [])

    def test_revocation_before_and_after_provider_prevents_disclosure(self):
        fixture = Fixture()
        fixture.allowed = False
        self.assertEqual(self.request(fixture).status_code, 404)
        self.assertEqual(fixture.store.values, [])
        fixture.allowed = True
        original = fixture.read
        def revoke(*args):
            raw = original(*args)
            fixture.allowed = False
            return raw
        fixture.context = replace(fixture.context, read_range=revoke)
        response = self.request(fixture)
        self.assertEqual(response.status_code, 404)
        self.assertEqual(fixture.transport.calls, 1)
        self.assertTrue(fixture.closed)

    def test_provider_budget_cancellation_and_raw_failure_mapping(self):
        for kind, status, code in (("budget", 422, "budget"), ("cancel", 409, "canceled"),
                                   ("transport", 503, "investigator_unavailable")):
            fixture = Fixture()
            if kind == "budget":
                fixture.budget = fixture.budget.model_copy(update={"tool_bytes": 0})
            elif kind == "cancel":
                fixture.context = replace(fixture.context, canceled=lambda: True)
            else:
                fixture.transport = ScriptedMock([RuntimeError(PRIVATE)])
            response = self.request(fixture)
            self.assertEqual((response.status_code, response.json()["code"]), (status, code))
            self.assertTrue(fixture.closed)

    def test_bad_resolver_and_response_bound_are_fixed(self):
        fixture = Fixture()
        fixture.resolve_error = RuntimeError(PRIVATE)
        self.assertEqual(self.request(fixture).status_code, 503)
        fixture.resolve_error = None
        with patch.object(routes, "MAX_RESPONSE_BYTES", 1):
            self.assertEqual(self.request(fixture).status_code, 503)
        self.assertTrue(fixture.closed)

    def test_router_is_inert_and_openapi_contains_no_profile_or_credentials(self):
        fixture = Fixture()
        app = fixture.app()
        schema = app.openapi()
        operation = schema["paths"][f"/api/v1/cases/{{case_id}}/investigator/answer"]["post"]
        props = operation["requestBody"]["content"]["application/json"]["schema"]["properties"]
        self.assertEqual(set(props), {"expected_case_revision", "association_ids", "include_search", "include_artifacts"})
        self.assertEqual(fixture.ports, [])
        self.assertEqual(fixture.store.values, [])

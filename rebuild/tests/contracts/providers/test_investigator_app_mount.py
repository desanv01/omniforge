"""No-loop factory/dependency/router proof, lazy engine identity and fake SQL."""
from contextlib import contextmanager
from dataclasses import replace
import importlib
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
from fastapi.security import HTTPAuthorizationCredentials
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse

from services.api.db import engine_for
from services.api.settings import Settings
from services.api.providers.case_answer_resolver import InvestigatorProfilePin, InvestigatorResolver
from services.api.providers import case_answer_route as routes
from adapters.models.contracts import Budget
from adapters.models.mock import ScriptedMock
from tests.contracts.providers import test_case_answer_resolver as persisted
from tests.contracts.providers.test_case_investigator import FakeStore, final_round

PATH = "/api/v1/cases/{case_id}/investigator/answer"


def inline(coroutine):
    try:
        coroutine.send(None)
    except StopIteration as done:
        return done.value
    else:
        coroutine.close()
        raise AssertionError("Unexpected asynchronous suspension in inert proof")


class AppMountTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Existing module-level default app must not discover local configuration.
        with patch.object(Settings, "from_env", return_value=None):
            cls.api = importlib.import_module("services.api.app")

    def setUp(self):
        self.fake = persisted.Engine()
        self.root = Path(Path(__file__).anchor) / "synthetic-unused-investigator-mount"
        self.settings = Settings("postgresql+psycopg://synthetic:synthetic@127.0.0.1:5432/omniforge_rebuild_mount_fixture", self.root)
        self.engine = engine_for(self.settings)  # Lazy: no server/DBAPI acquisition.
        self.addCleanup(self.engine.dispose)
        self.store = FakeStore()
        owner = self
        class Transport(ScriptedMock):
            def complete(self, *args, **kwargs):
                owner.assertEqual(owner.fake.checkouts, 0)
                return super().complete(*args, **kwargs)
        self.transport = Transport([final_round()])
        self.pin = InvestigatorProfilePin(self.fake.case, self.fake.profile, 3,
            Budget(calls=2, input_tokens=100000, output_tokens=1024, tool_bytes=32, wall_seconds=5))
        self.resolver = InvestigatorResolver(enabled=True, engine=self.engine, evidence_root=self.root,
            profile_pin=self.pin, store=self.store, transport=self.transport)
        self.auth_calls = 0
        @contextmanager
        def auth_connection():
            self.fake.checkouts += 1
            try:
                class Connection:
                    def execute(active, sql, params):
                        owner.auth_calls += 1
                        owner.assertEqual(str(sql), "SELECT id FROM principals WHERE token_hash=:hash")
                        found = owner.fake.principal if params["hash"] == owner.fake.token_hash else None
                        return persisted.Result(found)
                yield Connection()
            finally:
                self.fake.checkouts -= 1
        self.enterContext(patch.object(self.engine, "connect", side_effect=auth_connection))
        self.enterContext(patch.object(self.engine, "begin", side_effect=self.fake.begin))
        self.addCleanup(lambda: self.assertEqual(self.fake.checkouts, 0))

    def mounted(self, resolver=None, *, settings=None):
        return self.api.create_app(self.settings if settings is None else settings,
                                   investigator_resolver=self.resolver if resolver is None else resolver)

    def request(self, app, *, authorization=None):
        candidates = list(app.routes)
        # This installed FastAPI retains included routers lazily; their original
        # route objects carry the same dependency graph used by the mounted app.
        for entry in app.routes:
            router = getattr(entry, "original_router", None)
            if router is not None:
                candidates.extend(router.routes)
        route = next(route for route in candidates if getattr(route, "path", None) == PATH)
        authentication = route.dependant.dependencies[0]
        current = next(dependency.call for dependency in authentication.dependencies if dependency.name == "current")
        credentials = None
        if authorization:
            scheme, _, raw = authorization.partition(" ")
            credentials = HTTPAuthorizationCredentials(scheme=scheme, credentials=raw)
        principal = current(credentials=credentials)  # Actual app.event_principal.
        generator = authentication.call(credentials=credentials, current=principal)
        scope = inline(generator.__anext__())
        try:
            result = routes._execute(routes.CaseAnswerBindings(authentication.call, scope.resolve), scope.principal,
                self.fake.case, routes.AnswerRequest(expected_case_revision=2, association_ids=[]))
            return result.status_code, result.headers, json.loads(result.body)
        finally:
            inline(generator.aclose())

    def test_absent_injection_never_exposes_answer_and_search_mount_is_preserved(self):
        with patch.object(self.api, "engine_for") as factory, patch.object(Settings, "from_env") as discover:
            app = self.api.create_app()
            paths = app.openapi()["paths"]
        self.assertNotIn(PATH, paths)
        self.assertIn("/api/v1/cases/{case_id}/evidence/search", paths)
        factory.assert_not_called()
        discover.assert_not_called()
        self.assertEqual(self.fake.calls, [])

    def test_explicit_sources_borrow_exact_engine_root_without_factory_or_disposal(self):
        with patch.object(self.api, "engine_for") as factory, patch.object(self.engine, "dispose") as dispose:
            app = self.mounted()
            self.assertIs(app.state.engine, self.engine)
            self.assertIs(app.state.settings, self.settings)
            self.assertEqual(self.resolver.application_sources().evidence_root, app.state.settings.artifact_root)
            async def lifetime():
                async with app.router.lifespan_context(app):
                    pass
            inline(lifetime())
            factory.assert_not_called()
            dispose.assert_not_called()
        self.assertEqual(self.fake.calls, [])

    def test_owned_absent_or_disabled_sources_preserve_factory_and_disposal(self):
        for resolver in (None, InvestigatorResolver()):
            with patch.object(self.api, "engine_for", return_value=self.engine) as factory, patch.object(self.engine, "dispose") as dispose:
                app = self.api.create_app(self.settings, investigator_resolver=resolver)
                async def lifetime():
                    async with app.router.lifespan_context(app):
                        pass
                inline(lifetime())
                factory.assert_called_once_with(self.settings)
                dispose.assert_called_once()

    def test_mismatched_settings_root_or_nonexact_resolver_fail_before_factory(self):
        other = replace(self.settings, database_url=self.settings.database_url + "_other")
        other_root = replace(self.settings, artifact_root=self.root / "different")
        for settings, resolver in ((None, self.resolver), (other, self.resolver), (other_root, self.resolver), (self.settings, object())):
            with patch.object(self.api, "engine_for") as factory:
                with self.assertRaises(ValueError) as caught:
                    self.api.create_app(settings, investigator_resolver=resolver)
                factory.assert_not_called()
                self.assertIsNone(caught.exception.__context__)
                self.assertNotIn("synthetic:synthetic", str(caught.exception))
                self.assertNotIn(str(self.root), str(caught.exception))

    def test_app_dependency_adapter_router_fake_sql_and_provider_roundtrip(self):
        app = self.mounted()
        status, headers, body = self.request(app, authorization="Bearer " + self.fake.token)
        self.assertEqual(status, 200)
        self.assertEqual(body["answer"]["outcome"], "insufficient_data")
        self.assertEqual(body["usage"]["calls"], 1)
        self.assertEqual(self.transport.calls, 1)
        self.assertGreater(self.auth_calls, 0)
        self.assertEqual(self.fake.checkouts, 0)
        self.assertNotIn(self.fake.token, json.dumps(body))

    def test_missing_wrong_or_rotated_auth_denies_before_provider(self):
        app = self.mounted()
        for token in (None, "Basic synthetic", "Bearer wrong"):
            with self.assertRaises(HTTPException) as caught:
                self.request(app, authorization=token)
            self.assertEqual(caught.exception.status_code, 401)
            self.assertEqual(caught.exception.headers["WWW-Authenticate"], "Bearer")
        self.assertEqual(self.transport.calls, 0)
        self.assertEqual(self.store.values, [])

    def test_existing_middleware_keeps_request_identity_and_privacy_headers(self):
        app = self.mounted()
        dispatch = app.user_middleware[0].kwargs["dispatch"]
        request = Request({"type": "http", "headers": [], "method": "POST", "path": "/synthetic"})
        async def call_next(current):
            return JSONResponse({"request_id": current.state.request_id}, headers={"Cache-Control": "private, no-store"})
        response = inline(dispatch(request, call_next))
        self.assertEqual(json.loads(response.body)["request_id"], response.headers["X-Request-ID"])
        self.assertEqual(response.headers["Cache-Control"], "private, no-store")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")

    def test_enabled_openapi_is_provisional_and_no_lifecycle_io(self):
        app = self.mounted()
        operation = app.openapi()["paths"][PATH]["post"]
        self.assertEqual(operation["operationId"], "answer_readonly_case_investigation")
        props = operation["requestBody"]["content"]["application/json"]["schema"]["properties"]
        self.assertEqual(set(props), {"expected_case_revision", "association_ids", "include_search", "include_artifacts"})
        self.assertEqual(self.fake.calls, [])
        self.assertEqual(self.store.values, [])


if __name__ == "__main__":
    unittest.main()

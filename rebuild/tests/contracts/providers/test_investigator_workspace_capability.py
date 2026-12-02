"""Inert mounted-handler proof; no event loop, server, DB or provider."""
from contextlib import contextmanager
import importlib
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.exc import SQLAlchemyError
from starlette.exceptions import HTTPException

from adapters.models.contracts import Budget
from services.api.db import engine_for
from services.api.errors import Problem
from services.api.providers.case_answer_resolver import InvestigatorProfilePin, InvestigatorResolver
from services.api.providers import case_answer_route as answer_routes
from services.api.settings import Settings

ANSWER = "/api/v1/cases/{case_id}/investigator/answer"
REASON = "Explicit investigator answer endpoint supported; profile and case authorization are checked per request"


def inline(coroutine):
    try:
        coroutine.send(None)
    except StopIteration as done:
        return done.value
    coroutine.close()
    raise AssertionError("Unexpected suspension")


def routes(app):
    result = list(app.routes)
    for entry in app.routes:
        router = getattr(entry, "original_router", None)
        if router is not None:
            result.extend(router.routes)
    return result


class WorkspaceCapabilityTests(unittest.TestCase):
    def setUp(self):
        self.api = importlib.import_module("services.api.app")
        self.root = Path(Path(__file__).anchor) / "synthetic-unused-capability"
        self.settings = Settings("postgresql+psycopg://synthetic:synthetic@127.0.0.1:5432/omniforge_rebuild_capability_fixture", self.root)
        self.engine = engine_for(self.settings)  # Lazy only; connect is replaced.
        self.addCleanup(self.engine.dispose)
        self.store, self.transport = Mock(), Mock()
        self.case, self.profile, self.principal = (UUID(int=n) for n in (1, 2, 3))
        self.resolver = InvestigatorResolver(enabled=True, engine=self.engine, evidence_root=self.root,
            profile_pin=InvestigatorProfilePin(self.case, self.profile, 1,
                Budget(calls=1, input_tokens=100, output_tokens=100, tool_bytes=16, wall_seconds=1)),
            store=self.store, transport=self.transport)
        self.checkouts, self.sql = 0, []
        owner = self
        class Connection:
            def execute(self, statement, params):
                owner.sql.append(str(statement))
                owner.assertEqual(str(statement), "SELECT id FROM principals WHERE token_hash=:hash")
                return Mock(scalar_one_or_none=lambda: owner.principal)
        @contextmanager
        def connect():
            self.checkouts += 1
            try:
                yield Connection()
            finally:
                self.checkouts -= 1
        self.enterContext(patch.object(self.engine, "connect", side_effect=connect))
        self.enterContext(patch.object(self.engine, "begin", side_effect=AssertionError("No authority query permitted")))
        self.enterContext(patch.object(self.api, "engine_for", return_value=self.engine))
        self.migration = self.enterContext(patch.object(self.api, "migration_at", return_value=self.api.MIGRATION))
        self.directories = self.enterContext(patch.object(Path, "is_dir", return_value=True))
        self.access = self.enterContext(patch.object(self.api.os, "access", return_value=True))
        self.addCleanup(lambda: self.assertEqual(self.checkouts, 0))

    def app(self, resolver):
        return self.api.create_app(self.settings, investigator_resolver=resolver)

    def capabilities(self, app, credentials=True):
        route = next(r for r in routes(app) if getattr(r, "path", None) == "/api/v1/capabilities")
        principal = route.dependant.dependencies[0]
        current = principal.dependencies[0]
        auth = HTTPAuthorizationCredentials(scheme="Bearer", credentials="synthetic-token") if credentials else None
        context = current.call(credentials=auth)
        return route.endpoint(principal_id=principal.call(context=context)).model_dump(mode="json")

    def test_absent_and_explicit_disabled_preserve_exact_default_features(self):
        absent, disabled = self.app(None), self.app(InvestigatorResolver())
        first, second = self.capabilities(absent), self.capabilities(disabled)
        self.assertEqual(first, second)
        self.assertEqual(first, {"schema_version": 1, "features": {
            "cases": {"status": "available", "reason": "Local authenticated PostgreSQL case API"},
            "artifacts": {"status": "available", "reason": "Bounded local multipart and byte ranges"},
            "provider": {"status": "unverified", "reason": "Provider proof pending"},
            "scheduler": {"status": "unverified", "reason": "Scheduler recovery proof pending"},
            "executor": {"status": "unsupported", "reason": "No isolated executor configured"},
        }})
        self.assertNotIn(ANSWER, {getattr(r, "path", None) for r in routes(absent)})

    def test_enabled_mounted_ready_has_only_fixed_support_metadata(self):
        app = self.app(self.resolver)
        self.assertIn(ANSWER, {getattr(r, "path", None) for r in routes(app)})
        body = self.capabilities(app)
        self.assertEqual(body["features"]["investigator_answer"], {"status": "available", "reason": REASON})
        self.assertEqual(self.migration.call_count, 1)
        self.assertEqual(len(self.sql), 1)  # Existing principal query only.
        self.assertEqual(self.checkouts, 0)
        for hidden in (str(self.case), str(self.profile), str(self.root), "synthetic-token"):
            self.assertNotIn(hidden, json.dumps(body))
        self.store.get.assert_not_called()
        self.transport.complete.assert_not_called()

    def test_enabled_unready_database_or_artifacts_is_unverified(self):
        for database_ready, artifacts_ready in ((False, True), (True, False), (False, False)):
            with self.subTest(database_ready=database_ready, artifacts_ready=artifacts_ready):
                self.migration.return_value = self.api.MIGRATION if database_ready else "old"
                self.directories.return_value = artifacts_ready
                body = self.capabilities(self.app(self.resolver))
                self.assertEqual(body["features"]["investigator_answer"], {"status": "unverified", "reason": REASON})
        self.store.get.assert_not_called()
        self.transport.complete.assert_not_called()

    def test_health_failure_is_unverified_without_diagnostic_reflection(self):
        self.migration.side_effect = SQLAlchemyError("private diagnostic")
        body = self.capabilities(self.app(self.resolver))
        self.assertEqual(body["features"]["investigator_answer"]["status"], "unverified")
        self.assertNotIn("private diagnostic", json.dumps(body))

    def test_missing_authentication_refuses_before_health(self):
        with self.assertRaises(HTTPException) as caught:
            self.capabilities(self.app(self.resolver), credentials=False)
        self.assertEqual(caught.exception.status_code, 401)
        self.assertEqual(caught.exception.headers, {"WWW-Authenticate": "Bearer"})
        self.migration.assert_not_called()
        self.assertEqual(self.sql, [])

    def test_available_does_not_authorize_actual_mounted_answer(self):
        app = self.app(self.resolver)
        self.assertEqual(self.capabilities(app)["features"]["investigator_answer"]["status"], "available")
        route = next(r for r in routes(app) if getattr(r, "path", None) == ANSWER)
        authentication = route.dependant.dependencies[0]
        current = next(d.call for d in authentication.dependencies if d.name == "current")
        credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials="synthetic-token")
        principal = current(credentials=credentials)
        scope_generator = authentication.call(credentials=credentials, current=principal)
        scope = inline(scope_generator.__anext__())
        try:
            with patch.object(self.resolver, "resolve_authorized", side_effect=Problem(403, "grant_required", "forbidden", "Case grant required")) as deny:
                with self.assertRaises(Problem) as caught:
                    answer_routes._execute(answer_routes.CaseAnswerBindings(authentication.call, scope.resolve),
                        scope.principal, self.case, answer_routes.AnswerRequest(expected_case_revision=1, association_ids=[]))
                self.assertEqual(caught.exception.status, 403)
                deny.assert_called_once()
        finally:
            inline(scope_generator.aclose())
        self.store.get.assert_not_called()
        self.transport.complete.assert_not_called()


if __name__ == "__main__":
    unittest.main()

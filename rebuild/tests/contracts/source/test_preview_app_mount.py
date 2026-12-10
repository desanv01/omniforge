"""Actual app/dependency/composition route over synthetic catalog/evidence ports.

No event loop, ASGI server, socket, DBAPI, configuration or provider activation.
"""
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from starlette.exceptions import HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials
from starlette.requests import Request
from starlette.routing import Match

from services.api.app import create_app
from services.api.errors import Problem
from services.api.settings import Settings
from services.api.source import preview_boundary, preview_composition
import test_preview_composition as composition_fixture
from test_authorized_preview import ASSOCIATION, CASE, PRINCIPAL, ORIGINAL, REPLACEMENT, raw_export
from test_preview_boundary import inline_worker

PATH = '/api/v1/cases/{case_id}/artifacts/{association_id}/source/preview'
TOKEN = 'synthetic-preview-app-token'


def inline(coroutine):
    try:
        coroutine.send(None)
    except StopIteration as done:
        return done.value
    else:
        coroutine.close()
        raise AssertionError('Unexpected suspension in fake route proof')


class AppEngine:
    def __init__(self, evidence):
        self.evidence = evidence
        self.auth = []
        self.allowed = True
        self.dispose = Mock()
    @contextmanager
    def connect(self):
        owner = self
        with self.evidence.connect() as evidence:
            class Connection:
                def execute(self, statement, parameters):
                    if str(statement) == 'SELECT id FROM principals WHERE token_hash=:hash':
                        owner.auth.append(parameters)
                        found = PRINCIPAL if owner.allowed and parameters == {'hash': sha256(TOKEN.encode()).hexdigest()} else None
                        return type('AuthResult', (), {'scalar_one_or_none': lambda self: found})()
                    return evidence.execute(statement, parameters)
            yield Connection()


class SourcePreviewAppMountTests(unittest.TestCase):
    def setUp(self):
        self.fixture = composition_fixture.PreviewCompositionTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.engine = AppEngine(self.fixture.engine)
        self.settings = Settings('postgresql+psycopg://synthetic:synthetic@127.0.0.1:5432/omniforge_rebuild_preview_fake',
                                 self.fixture.evidence_root)
        self.consumed = 0
        self.addCleanup(lambda: self.assertEqual(self.fixture.engine.open_checkouts, 0))

    def app(self, enabled=True):
        with patch('services.api.app.engine_for', return_value=self.engine), \
             patch.object(Settings, 'from_env', side_effect=AssertionError('Config discovery forbidden')):
            return create_app(self.settings, source_preview_catalog_root=self.fixture.catalog_root if enabled else None)

    def request(self, *, method='POST', query=b'', body=None, case=CASE, association=ASSOCIATION, headers=None):
        raw = raw_export() if body is None else body
        async def receive():
            self.consumed += 1
            return dict(type='http.request', body=raw, more_body=False)
        return Request(dict(type='http', method=method, headers=[(b'content-type', b'application/json')]
                            if headers is None else headers,
            path=PATH.format(case_id=case, association_id=association), query_string=query), receive)

    def invoke(self, app, request, *, token=TOKEN, case=CASE, association=ASSOCIATION):
        route = next(route for route in app.routes if getattr(route, 'path', '') == PATH)
        self.assertIsNone(route.body_field)  # Framework cannot prebuffer JSON ahead of auth.
        dependency, = route.dependant.dependencies
        self.assertEqual(dependency.call.__name__, 'event_principal')
        credentials = None if token is None else HTTPAuthorizationCredentials(scheme='Bearer', credentials=token)
        principal = dependency.call(credentials=credentials)  # Real app authentication.
        self.assertEqual(self.consumed, 0)
        with patch.object(preview_boundary, 'run_in_threadpool', inline_worker):
            return inline(route.endpoint(request, case, association, principal))

    def dispatch(self, app, request, operation):
        async def call_next(current):
            try:
                model = operation()
                return JSONResponse(model.model_dump(mode='json'))
            except Problem as error:
                return inline(app.exception_handlers[Problem](current, error))
            except HTTPException as error:
                from starlette.exceptions import HTTPException as StarletteHTTPException
                return inline(app.exception_handlers[StarletteHTTPException](current, error))
        return inline(app.user_middleware[0].kwargs['dispatch'](request, call_next))

    def test_default_off_has_no_route_or_schema_delta_and_never_composes(self):
        with patch.object(preview_composition, 'compose_preview_bindings') as compose:
            app = self.app(False)
        compose.assert_not_called()
        self.assertNotIn(PATH, app.openapi()['paths'])
        # Default and explicitly absent injection are identical. The retained
        # generated schema is independently known to lag current default source;
        # this opt-in mount does not rewrite shared generated artifacts.
        self.assertEqual(app.openapi(), create_app().openapi())
        self.assertEqual(self.engine.auth, [])
        self.assertEqual(self.fixture.engine.events, [])

    def test_actual_mount_composition_authentication_reader_and_metadata_roundtrip(self):
        original = self.fixture.blob.read_bytes()
        with patch.object(preview_composition, 'compose_preview_bindings', wraps=preview_composition.compose_preview_bindings) as compose:
            app = self.app()
        self.assertIs(compose.call_args.kwargs['engine'], app.state.engine)
        self.assertEqual(compose.call_args.kwargs['evidence_root'], app.state.settings.artifact_root)
        self.assertEqual(compose.call_args.kwargs['catalog_root'], self.fixture.catalog_root)
        request = self.request()
        response = self.dispatch(app, request, lambda: self.invoke(app, request))
        self.assertEqual(response.status_code, 200)
        body = json.loads(response.body)
        self.assertEqual(body['member']['after_sha256'], sha256(REPLACEMENT).hexdigest())
        self.assertEqual(body['application'], 'not_performed')
        self.assertEqual(body['execution'], 'not_performed')
        self.assertEqual(body['remediation_effectiveness'], 'unverified')
        self.assertNotIn('theme', response.body.decode())
        self.assertNotIn(TOKEN, response.body.decode())
        self.assertEqual(self.fixture.blob.read_bytes(), original)
        self.assertEqual(self.engine.auth, [{'hash': sha256(TOKEN.encode()).hexdigest()}])
        for name, params in self.fixture.engine.events:
            if name == 'authorize':
                self.assertEqual(params, dict(case=CASE, association=ASSOCIATION, principal=PRINCIPAL,
                                             token=sha256(TOKEN.encode()).hexdigest()))
        self.assertEqual(response.headers['Cache-Control'], 'private, no-store')
        self.assertEqual(body.get('request_id', response.headers['X-Request-ID']), response.headers['X-Request-ID'])
        self.assertEqual(self.consumed, 1)

    def test_missing_wrong_or_rotated_principal_precedes_proposal_consumption(self):
        app = self.app()
        for token, allowed in ((None, True), ('wrong-token', True), (TOKEN, False)):
            with self.subTest(token_present=token is not None, allowed=allowed):
                self.engine.allowed = allowed
                request = self.request(body=b'PRIVATE_INVALID_PROPOSAL')
                response = self.dispatch(app, request, lambda: self.invoke(app, request, token=token))
                self.assertEqual(response.status_code, 401)
                self.assertEqual(response.headers['WWW-Authenticate'], 'Bearer')
                self.assertEqual(response.headers['Cache-Control'], 'private, no-store')
                self.assertNotIn('PRIVATE_INVALID_PROPOSAL', response.body.decode())
                self.assertEqual(self.consumed, 0)
                self.assertEqual(self.fixture.engine.events, [])

    def test_query_zero_foreign_selectors_and_revocation_never_return_preview(self):
        app = self.app()
        for query, case in ((b'path=PRIVATE', CASE), (b'', UUID(int=0))):
            request = self.request(query=query, case=case)
            response = self.dispatch(app, request, lambda: self.invoke(app, request, case=case))
            self.assertIn(response.status_code, (404, 422))
            self.assertEqual(self.consumed, 0)
            self.assertEqual(self.fixture.engine.events, [])
        self.consumed = 0
        request = self.request(case=UUID(int=99))
        response = self.dispatch(app, request, lambda: self.invoke(app, request, case=UUID(int=99)))
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response.headers['Cache-Control'], 'private, no-store')
        self.assertNotIn('before_sha256', response.body.decode())
        self.fixture.engine.events.clear()
        self.fixture.engine.denied_at = {self.fixture.engine.observations + 1}
        self.consumed = 0
        request = self.request()
        response = self.dispatch(app, request, lambda: self.invoke(app, request))
        self.assertEqual(response.status_code, 404)
        self.assertEqual([name for name, _ in self.fixture.engine.events], ['authorize'])

    def test_valid_principal_still_gets_bounded_body_refusal_without_read_or_reflection(self):
        app = self.app()
        request = self.request(body=b'PRIVATE_TOO_LARGE', headers=[(b'content-type', b'application/json'),
            (b'content-length', str(preview_boundary.MAX_PROPOSAL_BYTES + 1).encode())])
        response = self.dispatch(app, request, lambda: self.invoke(app, request))
        self.assertEqual(response.status_code, 413)
        self.assertEqual(self.consumed, 0)
        self.assertEqual(self.fixture.engine.events, [])
        self.assertEqual(response.headers['Cache-Control'], 'private, no-store')
        self.assertNotIn('PRIVATE_TOO_LARGE', response.body.decode())

    def test_unsupported_methods_router_and_all_enabled_errors_get_private_no_store(self):
        app = self.app()
        route = next(route for route in app.routes if getattr(route, 'path', '') == PATH)
        self.assertEqual(route.methods, {'POST'})
        for method in ('GET', 'PUT', 'PATCH', 'DELETE', 'HEAD'):
            request = self.request(method=method)
            self.assertEqual(route.matches(request.scope)[0], Match.PARTIAL)
            response = self.dispatch(app, request, lambda: (_ for _ in ()).throw(HTTPException(405, headers={'Allow': 'POST'})))
            self.assertEqual(response.status_code, 405)
            self.assertEqual(response.headers['Cache-Control'], 'private, no-store')
            self.assertEqual(response.headers['Allow'], 'POST')
        request = self.request(case='malformed-selector')
        async def validation(current):
            return await app.exception_handlers[RequestValidationError](current, RequestValidationError([]))
        response = inline(app.user_middleware[0].kwargs['dispatch'](request, validation))
        self.assertEqual(response.status_code, 422)
        self.assertEqual(response.headers['Cache-Control'], 'private, no-store')
        async def unexpected(current): raise RuntimeError('PRIVATE_DETAILS')
        response = inline(app.user_middleware[0].kwargs['dispatch'](self.request(), unexpected))
        self.assertEqual(response.status_code, 500)
        self.assertEqual(response.headers['Cache-Control'], 'private, no-store')
        self.assertNotIn('PRIVATE_DETAILS', response.body.decode())
        redirected = self.request()
        redirected.scope['path'] += '/'
        async def slash_redirect(current):
            return JSONResponse({}, status_code=307)
        response = inline(app.user_middleware[0].kwargs['dispatch'](redirected, slash_redirect))
        self.assertEqual(response.headers['Cache-Control'], 'private, no-store')

    def test_invalid_opt_in_is_fixed_refusal_and_settles_owned_lazy_engine(self):
        with patch('services.api.app.engine_for') as factory:
            with self.assertRaises(ValueError):
                create_app(source_preview_catalog_root=self.fixture.catalog_root)
            factory.assert_not_called()
        with patch('services.api.app.engine_for', return_value=self.engine):
            with self.assertRaises(ValueError) as caught:
                create_app(self.settings, source_preview_catalog_root=self.fixture.catalog_root / 'missing')
        self.engine.dispose.assert_called_once()
        self.assertNotIn(str(self.fixture.catalog_root), str(caught.exception))
        self.assertEqual(self.fixture.engine.events, [])

    def test_explicit_borrowed_engine_is_same_source_and_never_disposed_on_mount_refusal(self):
        from services.api.db import engine_for
        borrowed = engine_for(self.settings)  # Lazy existing factory, no checkout.
        self.addCleanup(borrowed.dispose)
        with patch.object(preview_composition, 'compose_preview_bindings', wraps=preview_composition.compose_preview_bindings) as compose, \
             patch.object(borrowed, 'dispose') as dispose:
            app = create_app(self.settings, runtime_engine=borrowed,
                             source_preview_catalog_root=self.fixture.catalog_root)
            self.assertIs(compose.call_args.kwargs['engine'], app.state.engine)
            self.assertIs(app.state.engine, borrowed)
            with self.assertRaises(ValueError):
                create_app(self.settings, runtime_engine=borrowed,
                           source_preview_catalog_root=self.fixture.catalog_root / 'missing')
            dispose.assert_not_called()


if __name__ == '__main__':
    unittest.main()

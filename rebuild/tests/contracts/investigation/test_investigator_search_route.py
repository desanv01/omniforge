"""In-process HTTP only, fake trusted ports, no config/DB/file acquisition."""
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import threading
import unittest
from unittest.mock import patch
from uuid import UUID

from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.exceptions import HTTPException

from packages.contracts.investigation.exact_search import Snapshot, SuppliedEvidence, search
from services.api import investigator_search_routes as routes
from services.api.investigator_search import InvestigatorSearchError
from services.api.settings import Settings
from services.api.streams import PrincipalContext

CASE, ASSOCIATION, PRINCIPAL = UUID(int=101), UUID(int=102), UUID(int=103)
PATH = f"/api/v1/cases/{CASE}/evidence/search"
PRIVATE = "PRIVATE_HTTP_SEARCH_SENTINEL"


class Fixture:
    def __init__(self):
        self.context = PrincipalContext(PRINCIPAL, "a" * 64)
        self.root = Path(Path(__file__).anchor) / "private-synthetic-root"
        self.engine_object = object()
        self.calls, self.threads = [], []
        self.loop_thread = None
        self.auth_error = None
        self.failure = None
        self.page_override = None
        self.request_identity = True
        raw = ("αxαx " + PRIVATE).encode()
        self.item = SuppliedEvidence(str(CASE), str(ASSOCIATION), 1, hashlib.sha256(raw).hexdigest(), len(raw), raw)

    def principal(self):
        if self.auth_error:
            raise self.auth_error
        return self.context

    def engine(self):
        self.threads.append(threading.get_ident())
        return self.engine_object

    def binder(self, engine, root, principal, case, selected):
        self.threads.append(threading.get_ident())
        self.calls.append((engine, root, principal, case, selected))
        def read(query, *, limit, cursor):
            self.threads.append(threading.get_ident())
            self.calls.append((query, limit, cursor))
            if self.failure:
                raise self.failure
            if self.page_override is not None:
                return self.page_override
            snapshot = Snapshot(str(case), (self.item,) if selected else ())
            return search(snapshot, query, limit=limit, cursor=cursor)
        return read

    def app(self, bound=True):
        app = FastAPI()
        @app.middleware("http")
        async def observe_thread(request, call_next):
            self.loop_thread = threading.get_ident()
            if self.request_identity:
                request.state.request_id = str(UUID(int=501))
            response = await call_next(request)
            if self.request_identity:
                response.headers["X-Request-ID"] = request.state.request_id
            return response
        app.include_router(routes.build_router(routes.SearchBindings(self.engine, self.principal, self.root) if bound else None))
        return app


class ExactSearchHTTP(unittest.TestCase):
    def body(self, **changes):
        return {"query": "α", "association_ids": [str(ASSOCIATION)], "limit": 1, **changes}

    def request(self, fixture, *, body=None, raw=None, headers=None, path=PATH, bound=True):
        with patch.object(routes, "bind_exact_evidence_search", fixture.binder), patch.object(
                Settings, "from_env", side_effect=AssertionError("Config discovery forbidden")) as config, patch(
                "sqlalchemy.create_engine", side_effect=AssertionError("Engine creation forbidden")) as create:
            with TestClient(fixture.app(bound)) as client:
                response = client.post(path, content=raw if raw is not None else json.dumps(body or self.body()).encode(),
                                       headers={"Content-Type": "application/json", **(headers or {})})
            config.assert_not_called()
            create.assert_not_called()
        self.assertEqual(response.headers["Cache-Control"], "private, no-store")
        self.assertNotIn(PRIVATE, response.text)
        self.assertNotIn(str(fixture.root), response.text)
        self.assertNotIn("a" * 64, response.text)
        return response

    def test_success_typed_metadata_fixed_scope_and_worker_thread(self):
        fixture = Fixture()
        response = self.request(fixture)
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["coverage"], "supplied_snapshot_only")
        self.assertEqual(body["case_id"], str(CASE))
        self.assertEqual([(x["start"], x["end"]) for x in body["matches"]], [(0, 2)])
        self.assertTrue(body["has_more"])
        self.assertEqual(body["total_matches"], 2)
        self.assertEqual(set(body["matches"][0]), {"association_id", "revision", "sha256", "start", "end", "location_id"})
        self.assertNotIn("query", body)
        self.assertLessEqual(len(response.content), routes.MAX_RESPONSE_BYTES)
        self.assertEqual(fixture.calls[0], (fixture.engine_object, fixture.root, fixture.context, CASE, (ASSOCIATION,)))
        self.assertTrue(fixture.threads)
        self.assertTrue(all(identifier != fixture.loop_thread for identifier in fixture.threads))

    def test_real_projection_cursor_and_explicit_empty_selection(self):
        fixture = Fixture()
        first = self.request(fixture).json()
        second = self.request(fixture, body=self.body(cursor=first["next_cursor"]))
        self.assertEqual(second.status_code, 200)
        self.assertEqual([(x["start"], x["end"]) for x in second.json()["matches"]], [(3, 5)])
        empty = self.request(fixture, body=self.body(association_ids=[]))
        self.assertEqual(empty.status_code, 200)
        self.assertEqual(empty.json()["matches"], [])
        self.assertEqual(empty.json()["total_matches"], 0)

    def test_authentication_and_absent_binding_fail_without_search(self):
        fixture = Fixture()
        fixture.auth_error = HTTPException(401, detail=PRIVATE)
        response = self.request(fixture)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.headers["WWW-Authenticate"], "Bearer")
        self.assertEqual(fixture.calls, [])
        fixture.auth_error, fixture.context = None, object()
        self.assertEqual(self.request(fixture).status_code, 401)
        self.assertEqual(self.request(Fixture(), bound=False).status_code, 503)

    def test_unknown_and_denied_case_have_same_refusal(self):
        fixture = Fixture()
        fixture.failure = InvestigatorSearchError("forbidden")
        responses = [self.request(fixture, path=path) for path in (PATH, PATH.replace(str(CASE), str(UUID(int=999))))]
        self.assertEqual([r.status_code for r in responses], [404, 404])
        for response in responses:
            self.assertEqual(response.json()["code"], "not_found")
            self.assertEqual(response.json()["message"], "Resource not found")

    def test_body_strict_shape_ids_query_and_page_bounds(self):
        bad = [self.body(limit=True), self.body(limit=101), self.body(query=" "), self.body(query="α" * 129),
               self.body(association_ids=[str(ASSOCIATION)] * 2), self.body(association_ids=[str(UUID(int=0))]),
               self.body(association_ids=[str(UUID(int=i)) for i in range(1, 34)]), self.body(case_id=str(CASE)),
               self.body(principal_id=str(PRINCIPAL)), self.body(cursor="x" * 101), self.body(association_ids="all")]
        for body in bad:
            fixture = Fixture()
            with self.subTest(body_keys=tuple(body)):
                self.assertEqual(self.request(fixture, body=body).status_code, 422)
                self.assertEqual(fixture.calls, [])
        self.assertEqual(self.request(Fixture(), path=PATH.replace(str(CASE), "PRIVATE_BAD_CASE")).status_code, 422)

    def test_duplicate_malformed_and_wrong_media_never_reach_binder(self):
        for raw in (b'{"query":"PRIVATE_HTTP_SEARCH_SENTINEL","query":"x","association_ids":[]}',
                    b'{"query":NaN,"association_ids":[]}', b'[]', b'\xff', b'{'):
            fixture = Fixture()
            self.assertEqual(self.request(fixture, raw=raw).status_code, 422)
            self.assertEqual(fixture.calls, [])
        self.assertEqual(self.request(Fixture(), headers={"Content-Type": "text/plain"}).status_code, 415)

    def test_header_and_stream_byte_bounds_precede_json_decode(self):
        for raw, headers in ((b'{}', {"Content-Length": str(routes.MAX_REQUEST_BYTES + 1)}),
                             (iter([b'x' * 4096, b'x' * 4097]), {})):
            fixture = Fixture()
            with patch.object(routes.json, "loads", side_effect=AssertionError("JSON parse forbidden")) as decode:
                response = self.request(fixture, raw=raw, headers=headers)
                self.assertEqual(response.status_code, 413)
                decode.assert_not_called()
            self.assertEqual(fixture.calls, [])

    def test_fixed_error_taxonomy_and_generic_private_failure(self):
        for code, status in (("invalid_arguments", 422), ("stale_cursor", 409), ("stale_selection", 409),
                             ("match_limit", 422), ("reader_failed", 503), ("selection_unavailable", 503)):
            fixture = Fixture()
            fixture.failure = InvestigatorSearchError(code)
            with self.subTest(code=code):
                response = self.request(fixture)
                self.assertEqual(response.status_code, status)
                self.assertNotIn("matches", response.json())
        fixture = Fixture()
        fixture.failure = RuntimeError(PRIVATE)
        self.assertEqual(self.request(fixture).status_code, 503)

    def test_stale_or_foreign_projection_cannot_escape(self):
        base = search(Snapshot(str(CASE), (Fixture().item,)), "α", limit=1)
        for page in (replace(base, case_id=str(UUID(int=999))), replace(base, coverage="whole_case"),
                     replace(base, matches=(replace(base.matches[0], association_id=str(UUID(int=999))),)),
                     replace(base, total_matches=0), object()):
            fixture = Fixture()
            fixture.page_override = page
            self.assertEqual(self.request(fixture).status_code, 503)

    def test_request_and_response_models_are_closed_in_openapi(self):
        schema = Fixture().app().openapi()
        operation = schema["paths"]["/api/v1/cases/{case_id}/evidence/search"]["post"]
        request = operation["requestBody"]["content"]["application/json"]["schema"]
        self.assertFalse(request["additionalProperties"])
        self.assertIn("association_ids", request["required"])
        self.assertFalse(schema["components"]["schemas"]["SearchResponse"]["additionalProperties"])

    def test_middleware_request_identity_and_standalone_fallback(self):
        fixture = Fixture()
        fixture.auth_error = HTTPException(401, detail=PRIVATE)
        response = self.request(fixture)
        self.assertEqual(response.json()["request_id"], response.headers["X-Request-ID"])
        fixture.request_identity = False
        response = self.request(fixture)
        self.assertNotIn("X-Request-ID", response.headers)
        self.assertNotEqual(UUID(response.json()["request_id"]).int, 0)
        self.assertEqual(response.headers["WWW-Authenticate"], "Bearer")


if __name__ == "__main__":
    unittest.main(failfast=True)

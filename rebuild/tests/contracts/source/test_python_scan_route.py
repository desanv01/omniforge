"""Exercise the mounted router with synthetic grants and temporary evidence."""
import json
import unittest
from unittest.mock import patch
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPBearer

from services.api.source import python_scan_route
import test_authorized_python_scan as scan_fixture
from test_authorized_preview import ASSOCIATION, AUTHENTICATED, CASE
from test_preview_app_mount import inline
from test_preview_boundary import inline_worker


class PythonScanRouteTests(unittest.TestCase):
    def setUp(self):
        self.fixture = scan_fixture.AuthorizedPythonScanTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.receives = 0
        bearer = HTTPBearer(auto_error=False)

        async def principal(credentials=Depends(bearer)):
            if credentials is None or credentials.credentials != "synthetic-scan-token":
                raise HTTPException(401, detail="PRIVATE_AUTH_DETAIL")
            return AUTHENTICATED

        root = self.fixture.blob.parents[2]
        self.app = FastAPI()
        self.app.include_router(python_scan_route.build_python_scan_router(
            enabled=True, principal=principal, engine=self.fixture.engine,
            catalog_root=root / "catalog", evidence_root=root / "evidence",
        ))

    def invoke(self, *, token=True, query=b"", body=b"", case=CASE):
        path = python_scan_route.PATH.format(case_id=case, association_id=ASSOCIATION)
        headers = [(b"authorization", b"Bearer synthetic-scan-token")] if token else []
        messages = []

        async def receive():
            self.receives += 1
            return {"type": "http.request", "body": body, "more_body": False}

        async def send(message):
            messages.append(message)

        scope = {"type": "http", "method": "POST", "path": path, "query_string": query,
                 "headers": headers, "scheme": "http", "server": ("synthetic", 80)}
        with patch.object(python_scan_route, "run_in_threadpool", inline_worker):
            inline(self.app(scope, receive, send))
        self.assertEqual(dict(messages[0]["headers"])[b"cache-control"], b"private, no-store")
        payload = b"".join(item.get("body", b"") for item in messages[1:])
        for private in (b"PRIVATE_", b"private/member.py", b"synthetic-scan-token"):
            self.assertNotIn(private, payload)
        return messages[0]["status"], json.loads(payload)

    def test_opt_in_route_returns_sanitized_real_observation(self):
        self.assertEqual(python_scan_route.build_python_scan_router().routes, [])
        status, receipt = self.invoke()
        self.assertEqual((status, receipt["outcome"], receipt["association_id"]), (200, "findings", str(ASSOCIATION)))
        self.assertEqual(len(receipt["findings"]), 1)
        self.assertEqual(receipt["findings"][0]["end"], len(self.fixture.line))
        self.assertEqual(self.fixture.blob.read_bytes(), self.fixture.body)

    def test_authentication_selectors_and_current_grant_fail_closed(self):
        self.assertEqual(self.invoke(token=False, body=b"PRIVATE_BODY")[0], 401)
        self.assertEqual(self.receives, 0)
        self.assertEqual(self.invoke(query=b"path=PRIVATE_PATH")[0], 422)
        self.assertEqual(self.invoke(body=b"PRIVATE_BODY")[0], 422)
        self.assertEqual(self.invoke(case="bad-id")[0], 422)
        self.assertEqual(self.fixture.engine.events, [])
        self.fixture.engine.denied_at = {1}
        self.assertEqual(self.invoke(case=UUID(int=1))[0], 404)
        self.assertEqual([name for name, _ in self.fixture.engine.events], ["authorize"])

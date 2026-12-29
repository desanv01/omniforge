"""Disposable, byte-exact search fixture and in-process passage route."""
from dataclasses import replace
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import MagicMock, Mock, patch
from uuid import uuid4, uuid5

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from services.api.errors import Problem
from services.api.review import routes as review_routes
from services.api.review.store import Links
from services.api.workbench import documents, research, routes
from tests.contracts.workbench.test_documents import CASE, EPOCH, OWNER, WORKSPACE, Port, source


class PassageAccess(TestCase):
    def setUp(self):
        self.raw = "Café 東京\r\nReview ready\r\nReview ready\r\n".encode()
        self.items = [source(self.raw, "A.txt", 10), source(self.raw, "B.txt", 11)]
        self.a, self.b = (item for item, _ in self.items)

    def test_equal_files_keep_four_exact_hits_with_distinct_byte_citations(self):
        self.assertEqual(len(self.raw), 42)
        scope = Port(self.items), WORKSPACE, CASE, OWNER, EPOCH
        stats = documents.build(*scope, self.items, lambda: True)
        page = documents.search(*scope, "Review ready", mode="exact", selected=self.items,
                                check=lambda: True, generation=stats["generation"])
        self.assertEqual((stats["documents"], page["total"]), (2, 4))
        self.assertCountEqual(
            [(hit["association_id"], hit["start_byte"], hit["end_byte"]) for hit in page["hits"]],
            [(str(item.id), start, start + 12) for item in (self.a, self.b) for start in (14, 28)])

    def test_changed_grant_after_read_withholds_passage_until_reopened(self):
        app = FastAPI()
        self.links = Links(Mock(), None, CASE, OWNER, 3, uuid4())
        package = SimpleNamespace(snapshot=SimpleNamespace(origins=[self.a, self.b]),
                                  blobs={self.b.sha256: self.raw})
        session = SimpleNamespace(binding="synthetic")

        def principal(request: Request):
            request.state.check_defense_owner = Mock()
            request.state.workspace = SimpleNamespace(id=WORKSPACE, generation=EPOCH)
            return SimpleNamespace(principal_id=OWNER)

        @app.exception_handler(Problem)
        async def problem(request, exc):
            return JSONResponse(status_code=exc.status, content={"code": exc.code})

        def rotate(links, origin, start, end):
            self.assertEqual((origin.id, start, end), (self.b.id, 28, 40))
            self.links = replace(links, access_revision=uuid4())
            return []

        for module in (routes, review_routes):
            self.enterContext(patch.object(module, "_locked", side_effect=lambda *a, **kw: self.links))
        self.enterContext(patch.object(routes.package_routes, "_scope", return_value=(session, None)))
        self.enterContext(patch.object(routes, "capture", return_value=(package, {}, {}, {})))
        self.enterContext(patch("services.api.workbench.health.writable", return_value=True))
        routes.mount(app, MagicMock(), None, principal)
        client = self.enterContext(TestClient(app))
        payload = dict(association_id=str(self.b.id), start_byte=28, end_byte=40)

        def read(grant):
            token = str(uuid5(EPOCH, str(grant) + session.binding))
            return client.post(f"/api/v1/cases/{CASE}/workbench/work", headers={"Idempotency-Key": "read"},
                               json=dict(action="passage", expected_revision=3, access_revision=token,
                                         generation=0, payload=payload))

        old = self.links.access_revision
        with patch.object(research, "targets", side_effect=rotate) as targets:
            denied = read(old)
            targets.assert_called_once()
            self.assertEqual((denied.status_code, denied.json()), (409, {"code": "review_access_changed"}))
            self.assertEqual(read(old).status_code, 409)
            targets.assert_called_once()
        with patch.object(research, "targets", return_value=[]):
            reopened = read(self.links.access_revision)
            self.assertEqual(reopened.status_code, 200)
            self.assertEqual(reopened.json()["result"]["text"], "Review ready")

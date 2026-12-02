"""In-process FastAPI/application proof; injected auth/engine/storage only."""
from datetime import datetime, timezone
import importlib
import json
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from pydantic import ValidationError

from packages.contracts.investigation.portable_report import RunReportWindow, compose_portable_report
from services.api.runs import routes
from services.api.runs.contracts import RunEvent, RunPortableReportPage
from services.api.runs.report_capability import RunReportCapabilityError
from services.api.runs.timeline_storage import RunTimelineStorageError
from services.api.settings import Settings
from tests.contracts.investigation import test_run_timeline_route as timeline_fixture


RUN = timeline_fixture.RUN
PATH = "/api/v1/runs/" + str(RUN) + "/report"


def encoded(after=0, kinds=("queued",), more=False):
    rows = tuple(RunEvent.model_construct(run_id=RUN, sequence=after + i + 1, type=kind,
        attempt_id=None, occurred_at=datetime(2026, 12, 2, tzinfo=timezone.utc),
        payload={"secret": "PRIVATE_PAYLOAD"}, schema_version=1) for i, kind in enumerate(kinds))
    return compose_portable_report((RunReportWindow(RUN, rows, after, more),)).canonical_json()


class ReportFixture(timeline_fixture.RouteFixture):
    def binder(self, connection, identity, run_id):
        self.calls.append((connection, identity, run_id))
        def export(*, after_sequence, limit):
            self.calls.append((after_sequence, limit))
            if self.failure: raise self.failure
            return self.projection if self.projection is not None else encoded(after_sequence)
        return export


class ApplicationFixture(timeline_fixture.ApplicationFixture):
    binder = ReportFixture.binder


class PortableReportRouteProof(unittest.TestCase):
    def request(self, fixture, path=PATH, headers=None, bound=True):
        with patch.object(routes, "bind_run_portable_report_storage", fixture.binder):
            with TestClient(fixture.app(bound=bound)) as client:
                result = client.get(path, headers=headers or {})
        self.assertEqual(result.headers["cache-control"], "private, no-store")
        self.assertNotIn("PRIVATE", result.text)
        return result

    def test_canonical_success_resumable_window_and_closed_connection(self):
        fixture = ReportFixture()
        fixture.projection = encoded(5, ("succeeded", "cleanup_unresolved"), True)
        result = self.request(fixture, PATH + "?after=5&limit=2", {"Accept": "text/event-stream"})
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.content, fixture.projection)
        self.assertEqual(result.headers["content-type"], "application/json")
        report = result.json()
        timeline = report["windows"][0]["timeline"]
        self.assertEqual((timeline["after_sequence"], timeline["next_after"]), (5, 7))
        self.assertTrue(timeline["partial"] and timeline["has_more"])
        self.assertEqual(report["evidence"], [])
        self.assertEqual(report["claim_verification"], "not_performed")
        self.assertEqual((fixture.opens, fixture.closed), (1, 1))
        self.assertEqual(fixture.calls, [(fixture.conn, timeline_fixture.IDENTITY, RUN), (5, 2)])
        self.assertEqual(fixture.fallback_calls, 0)

    def test_authentication_and_absent_current_context_do_not_open_storage(self):
        fixture = ReportFixture()
        result = self.request(fixture, bound=False)
        self.assertEqual((result.status_code, result.json()["code"]), (503, "report_unavailable"))
        self.assertEqual((fixture.opens, fixture.fallback_calls), (0, 0))
        fixture = ReportFixture()
        fixture.auth_failure = True
        result = self.request(fixture)
        self.assertEqual(result.status_code, 401)
        self.assertEqual(result.headers["www-authenticate"], "Bearer")
        self.assertEqual(fixture.opens, 0)
        fixture = ReportFixture()
        fixture.event_principal = lambda: RUN
        self.assertEqual(self.request(fixture).status_code, 503)
        self.assertEqual(fixture.opens, 0)

    def test_cursor_limit_uuid_and_unsupported_evidence_inputs(self):
        for query in ("after=-1", "after=1.0", "after=9223372036854775808", "limit=0", "limit=101",
                      "limit=1.0", "limit=true", "limit=1000", "location_ids=PRIVATE_ID",
                      "principal_id=PRIVATE_ID", "after=1&after=1"):
            fixture = ReportFixture()
            self.assertEqual(self.request(fixture, PATH + "?" + query).status_code, 422)
            self.assertEqual(fixture.opens, 0)
        fixture = ReportFixture()
        result = self.request(fixture, PATH + "?after=2", {"Last-Event-ID": "3"})
        self.assertEqual((result.status_code, result.json()["code"]), (409, "event_cursor_conflict"))
        self.assertEqual(fixture.opens, 0)
        self.assertEqual(self.request(ReportFixture(), "/api/v1/runs/PRIVATE_BAD/report").status_code, 422)

    def test_fixed_storage_errors_preserve_not_found_cursor_and_unavailable(self):
        for error, status, code in (
                (RunReportCapabilityError("forbidden"), 404, "not_found"),
                (RunReportCapabilityError("invalid_context"), 404, "not_found"),
                (RunTimelineStorageError("cursor_ahead"), 409, "event_cursor_ahead"),
                (RunReportCapabilityError("invalid_window"), 422, "invalid_event_cursor"),
                (RunReportCapabilityError("reader_failed"), 503, "report_unavailable"),
                (RunReportCapabilityError("report_failed"), 503, "report_unavailable")):
            fixture = ReportFixture()
            fixture.failure = error
            result = self.request(fixture)
            self.assertEqual((result.status_code, result.json()["code"]), (status, code))
            self.assertEqual((fixture.opens, fixture.closed), (1, 1))
        fixture = ReportFixture()
        fixture.exit_failure = True
        self.assertEqual(self.request(fixture).status_code, 503)

    def test_closed_dto_canonical_boundaries_and_no_evidence_profile(self):
        valid = encoded()
        self.assertIsInstance(RunPortableReportPage.model_validate_json(valid), RunPortableReportPage)
        for change in ({"schema_version": True}, {"partial_windows": True}, {"unresolved_evidence": 0},
                       {"evidence": [{"body": "PRIVATE_BODY"}]}, {"payload": "PRIVATE_BODY"}):
            body = json.loads(valid)
            body.update(change)
            with self.assertRaises(ValidationError):
                RunPortableReportPage.model_validate_json(json.dumps(body))
            fixture = ReportFixture()
            fixture.projection = json.dumps(body).encode()
            self.assertEqual(self.request(fixture).status_code, 503)
        for raw in (valid + b" ", b"{}", b"x" * (routes.MAX_REPORT_BYTES + 1)):
            fixture = ReportFixture()
            fixture.projection = raw
            self.assertEqual(self.request(fixture).status_code, 503)
        fixture = ReportFixture()
        body = json.loads(valid)
        body["windows"][0]["timeline"]["run_id"] = str(timeline_fixture.OTHER)
        fixture.projection = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(self.request(fixture).status_code, 503)

    def test_openapi_operation_profile_and_original_routes_remain(self):
        schema = ReportFixture().app().openapi()
        operation = schema["paths"]["/api/v1/runs/{run_id}/report"]["get"]
        self.assertEqual(operation["operationId"], "get_run_portable_report")
        self.assertEqual({parameter["name"] for parameter in operation["parameters"]},
                         {"run_id", "after", "limit", "Last-Event-ID"})
        self.assertEqual(operation["responses"]["200"]["content"]["application/json"]["schema"],
                         {"$ref": "#/components/schemas/RunPortableReportPage"})
        report = schema["components"]["schemas"]["RunPortableReportPage"]
        self.assertFalse(report["additionalProperties"])
        self.assertEqual(report["properties"]["windows"]["maxItems"], 1)
        self.assertEqual(report["properties"]["evidence"]["maxItems"], 0)
        for path, method, operation_id in (("/api/v1/runs/{run_id}/timeline", "get", "get_run_timeline"),
                    ("/api/v1/runs/{run_id}/events", "get", "list_run_events"),
                    ("/api/v1/runs/{run_id}/cancel", "post", "cancel_run"),
                    ("/api/v1/cases/{case_id}/runs", "post", "create_run")):
            self.assertEqual(schema["paths"][path][method]["operationId"], operation_id)

    def test_actual_application_middleware_success_auth_failure_and_unrelated_route(self):
        fixture = ApplicationFixture()
        with patch.object(Settings, "from_env", return_value=None):
            module = importlib.import_module("services.api.app")
            app = module.create_app(settings=None)
        app.state.engine = fixture
        with patch.object(routes, "bind_run_portable_report_storage", fixture.binder):
            with TestClient(app) as client:
                unauthenticated = client.get(PATH)
                self.assertEqual(unauthenticated.status_code, 401)
                result = client.get(PATH, headers={"Authorization": "Bearer SYNTHETIC_ONLY"})
                self.assertEqual(result.status_code, 200)
                self.assertEqual(result.content, encoded())
                fixture.failure = RunReportCapabilityError("forbidden")
                denied = client.get(PATH, headers={"Authorization": "Bearer SYNTHETIC_ONLY"})
                self.assertEqual(denied.status_code, 404)
                for response in (unauthenticated, result, denied):
                    self.assertEqual(response.headers["cache-control"], "private, no-store")
                    self.assertNotIn("PRIVATE", response.text)
                self.assertEqual(denied.headers["x-request-id"], denied.json()["request_id"])
                self.assertEqual(fixture.opens, fixture.closed)
                health = client.get("/api/v1/system/health")
                self.assertEqual(health.headers["cache-control"], "no-store")
        self.assertEqual(fixture.disposed, 1)


if __name__ == "__main__":
    unittest.main()

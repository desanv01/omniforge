"""Real in-process FastAPI routing with fake scope/storage and connection ownership."""
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import importlib
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import UUID

from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError
from starlette.exceptions import HTTPException

from packages.contracts.investigation.run_timeline import project_timeline
from services.api.runs import routes
from services.api.runs.contracts import RunEvent, RunTimelinePage
from services.api.runs.routes import RunBindings, build_router
from services.api.runs.timeline_storage import RunTimelineStorageError
from services.api.streams import PrincipalContext
from services.api.settings import Settings


RUN, PRINCIPAL, OTHER = UUID(int=51), UUID(int=52), UUID(int=53)
IDENTITY = PrincipalContext(PRINCIPAL, "a"*64)
NOW = datetime(2026,12,1,tzinfo=timezone.utc)
PATH = "/api/v1/runs/"+str(RUN)+"/timeline"


def projected(after=0, kinds=("queued",), more=False):
    events=tuple(RunEvent(run_id=RUN,sequence=after+i+1,type=kind,attempt_id=None,
                         occurred_at=NOW,payload={"message":"PRIVATE_PAYLOAD"})
                 for i,kind in enumerate(kinds))
    return project_timeline(RUN,events,after_sequence=after,has_more=more)


class RouteFixture:
    def __init__(self):
        self.calls=[];self.opens=0;self.closed=0;self.auth_calls=0;self.fallback_calls=0
        self.failure=None;self.auth_failure=False;self.exit_failure=False;self.projection=None
        self.conn=object()
    def event_principal(self):
        self.auth_calls+=1
        if self.auth_failure: raise HTTPException(401,detail="PRIVATE_AUTH")
        return IDENTITY
    def principal(self): self.fallback_calls+=1;raise AssertionError("Legacy principal fallback forbidden")
    def engine(self): return self
    def connect(self): return self
    def __enter__(self): self.opens+=1;return self.conn
    def __exit__(self,*a):
        self.closed+=1
        if self.exit_failure: raise RuntimeError("PRIVATE_CLOSE")
    def binder(self,connection,identity,run_id):
        self.calls.append((connection,identity,run_id))
        def read(*,after_sequence,limit):
            self.calls.append((after_sequence,limit))
            if self.failure: raise self.failure
            return self.projection if self.projection is not None else projected(after_sequence)
        return read
    def app(self, bound=True):
        app=FastAPI()
        app.include_router(build_router(RunBindings(self.engine,self.principal,lambda *a:None,
            lambda *a:None,lambda *a:None,event_principal=self.event_principal if bound else None)))
        return app


class ApplicationFixture(RouteFixture):
    """Actual auth dependency reads only this fake connection's scalar result."""
    def __init__(self):
        super().__init__()
        self.auth_result=PRINCIPAL;self.sql=[];self.disposed=0
        owner=self
        class AuthConnection:
            def execute(inner,sql,parameters):
                owner.sql.append((str(sql),dict(parameters)))
                if str(sql)!="SELECT id FROM principals WHERE token_hash=:hash":
                    raise AssertionError("Unexpected SQL in middleware fixture")
                return SimpleNamespace(scalar_one_or_none=lambda:owner.auth_result)
        self.conn=AuthConnection()
    def dispose(self): self.disposed+=1


class TimelineRouteProof(unittest.TestCase):
    def request(self,fixture,path=PATH,headers=None,bound=True):
        with patch.object(routes,"bind_run_timeline_storage",fixture.binder):
            with TestClient(fixture.app(bound=bound)) as client:
                response=client.get(path,headers=headers or {})
        self.assertEqual(response.headers["cache-control"],"private, no-store")
        self.assertNotIn("PRIVATE",response.text)
        return response

    def test_01_success_projection_closed_connection_and_payload_free_json(self):
        fixture=RouteFixture();fixture.projection=projected(5,("succeeded","cleanup_unresolved"),True)
        response=self.request(fixture,PATH+"?after=5&limit=2",headers={"Accept":"text/event-stream"})
        self.assertEqual(response.status_code,200)
        body=response.json()
        self.assertEqual((body["run_id"],body["after_sequence"],body["next_after"]),(str(RUN),5,7))
        self.assertTrue(body["has_more"] and body["partial"])
        self.assertTrue(body["entries"][0]["terminal_looking_label"])
        self.assertEqual(body["entries"][1]["event_type"],"cleanup_unresolved")
        self.assertTrue(body["entries"][1]["cleanup_label"])
        self.assertEqual(body["authority"],"supplied_metadata_only")
        self.assertNotIn("payload",response.text)
        self.assertEqual((fixture.opens,fixture.closed),(1,1))
        self.assertEqual(fixture.calls,[(fixture.conn,IDENTITY,RUN),(5,2)])
        self.assertEqual(fixture.fallback_calls,0)

    def test_02_absent_binding_and_unauthenticated_cannot_open_connection(self):
        fixture=RouteFixture()
        response=self.request(fixture,bound=False)
        self.assertEqual(response.status_code,503)
        self.assertEqual(response.json()["code"],"timeline_unavailable")
        self.assertEqual((fixture.opens,fixture.auth_calls,fixture.fallback_calls),(0,0,0))
        fixture=RouteFixture();fixture.auth_failure=True
        response=self.request(fixture)
        self.assertEqual(response.status_code,401)
        self.assertEqual(response.json()["code"],"authentication_required")
        self.assertEqual(response.headers["www-authenticate"],"Bearer")
        self.assertEqual(fixture.opens,0)

    def test_03_unknown_denied_and_revoked_share_same_not_found_envelope(self):
        for code in ("forbidden","invalid_context"):
            fixture=RouteFixture();fixture.failure=RunTimelineStorageError(code)
            response=self.request(fixture)
            self.assertEqual(response.status_code,404)
            self.assertEqual(response.json()["code"],"not_found")
            self.assertEqual(response.json()["message"],"Resource not found")
            self.assertEqual((fixture.opens,fixture.closed),(1,1))

    def test_04_after_limit_uuid_and_header_errors_use_fixed_envelopes(self):
        for query in ("after=-1","after=1.0","after=PRIVATE_BAD","after=9223372036854775808",
                      "limit=0","limit=101","limit=1.0","limit=true","limit=1000"):
            fixture=RouteFixture();response=self.request(fixture,PATH+"?"+query)
            self.assertEqual(response.status_code,422)
            self.assertEqual(fixture.opens,0)
        fixture=RouteFixture()
        response=self.request(fixture,PATH+"?after=2",headers={"Last-Event-ID":"3"})
        self.assertEqual(response.status_code,409)
        self.assertEqual(response.json()["code"],"event_cursor_conflict")
        self.assertEqual(fixture.opens,0)
        response=self.request(RouteFixture(),"/api/v1/runs/PRIVATE_BAD/timeline")
        self.assertEqual(response.status_code,422)
        self.assertEqual(response.json()["code"],"invalid_request")

    def test_05_cursor_ahead_and_storage_failure_remain_distinct(self):
        for code,status,expected in (("cursor_ahead",409,"event_cursor_ahead"),
                                      ("reader_failed",503,"timeline_unavailable"),
                                      ("invalid_page",503,"timeline_unavailable")):
            fixture=RouteFixture();fixture.failure=RunTimelineStorageError(code)
            response=self.request(fixture)
            self.assertEqual((response.status_code,response.json()["code"]),(status,expected))
            self.assertEqual((fixture.opens,fixture.closed),(1,1))

    def test_06_exit_failure_discards_success_and_malformed_projection_refuses(self):
        fixture=RouteFixture();fixture.exit_failure=True
        response=self.request(fixture)
        self.assertEqual(response.status_code,503)
        self.assertNotIn("entries",response.json())
        fixture=RouteFixture();fixture.projection={**asdict(projected()),"payload":"PRIVATE_RAW"}
        response=self.request(fixture)
        self.assertEqual(response.status_code,503)
        self.assertEqual(fixture.closed,1)

    def test_07_response_models_are_closed_bounded_and_strict(self):
        valid=asdict(projected())
        for changes in ({"schema_version":True},{"after_sequence":True},{"partial":True},
                        {"payload":"PRIVATE_RAW"},{"entries":tuple(valid["entries"]*101)}):
            with self.assertRaises(ValidationError): RunTimelinePage.model_validate({**valid,**changes})
        for entry_change in ({"sequence":True},{"event_type":"PRIVATE_TYPE"},
                             {"payload":"PRIVATE_RAW"},{"occurred_at_utc":"a"*65}):
            entry={**valid["entries"][0],**entry_change}
            with self.assertRaises(ValidationError): RunTimelinePage.model_validate({**valid,"entries":(entry,)})

    def test_08_identity_query_cannot_override_scope_and_existing_routes_stay_present(self):
        fixture=RouteFixture()
        response=self.request(fixture,PATH+"?run_id="+str(OTHER)+"&principal_id="+str(OTHER))
        self.assertEqual(response.status_code,200)
        self.assertEqual(fixture.calls[0][1:],(IDENTITY,RUN))
        original_router=build_router(RunBindings(fixture.engine,fixture.principal,lambda *a:None,
            lambda *a:None,lambda *a:None,event_principal=fixture.event_principal))
        paths={route.path for route in original_router.routes if hasattr(route,'path')}
        self.assertIn('/api/v1/runs/{run_id}/events',paths)
        self.assertIn('/api/v1/runs/{run_id}/cancel',paths)
        self.assertIn('/api/v1/cases/{case_id}/runs',paths)

    def actual_application(self,fixture):
        # Patch discovery BEFORE importing the module-level app bootstrap.
        # create_app(None) also avoids Settings construction/path/config reads.
        with patch.object(Settings,'from_env',return_value=None):
            module=importlib.import_module('services.api.app')
            app=module.create_app(settings=None)
        app.state.engine=fixture
        return app

    def test_09_actual_application_middleware_preserves_timeline_auth_and_error_cache(self):
        fixture=ApplicationFixture()
        app=self.actual_application(fixture)
        with patch.object(routes,'bind_run_timeline_storage',fixture.binder):
            with TestClient(app) as client:
                unauthenticated=client.get(PATH)
                self.assertEqual(unauthenticated.status_code,401)
                self.assertEqual(unauthenticated.json()['code'],'authentication_required')
                self.assertEqual(fixture.opens,0)
                fixture.failure=RunTimelineStorageError('forbidden')
                denied=client.get(PATH,headers={'Authorization':'Bearer SYNTHETIC_ONLY'})
                self.assertEqual(denied.status_code,404)
                self.assertEqual(denied.json()['code'],'not_found')
                self.assertEqual(fixture.opens,fixture.closed)
                for response in (unauthenticated,denied):
                    self.assertEqual(response.headers['cache-control'],'private, no-store')
                    self.assertEqual(response.headers['x-request-id'],response.json()['request_id'])
                    self.assertNotIn('SYNTHETIC_ONLY',response.text)
                    self.assertNotIn('PRIVATE',response.text)
        self.assertEqual(fixture.disposed,1)

    def test_10_actual_application_preserves_success_and_unrelated_no_store(self):
        fixture=ApplicationFixture()
        app=self.actual_application(fixture)
        with patch.object(routes,'bind_run_timeline_storage',fixture.binder):
            with TestClient(app) as client:
                response=client.get(PATH,headers={'Authorization':'Bearer SYNTHETIC_ONLY'})
                self.assertEqual(response.status_code,200)
                self.assertEqual(response.headers['cache-control'],'private, no-store')
                self.assertEqual(response.json()['run_id'],str(RUN))
                self.assertNotIn('payload',response.text)
                self.assertEqual((fixture.opens,fixture.closed),(2,2)) # auth then timeline
                identity=fixture.calls[0][1]
                self.assertEqual(identity.principal_id,PRINCIPAL)
                self.assertEqual(identity.token_digest,hashlib.sha256(b'SYNTHETIC_ONLY').hexdigest())
                before=len(fixture.sql)
                health=client.get('/api/v1/system/health')
                self.assertEqual(health.status_code,200)
                self.assertEqual(health.headers['cache-control'],'no-store')
                self.assertEqual(len(fixture.sql),before)
        self.assertEqual(fixture.disposed,1)


if __name__=='__main__': unittest.main()

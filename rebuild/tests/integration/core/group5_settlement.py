"""Lost window, old grant, low disk. Cleanup must not reopen old evidence or publish a receipt."""
from unittest.mock import patch
from uuid import uuid4

from sqlalchemy import text

from tests.integration.core.group5_workbench import Witness, cases, client, post


def journey(profile):
    _, engine, owner, _ = profile
    with client(profile, Witness()) as http:
        case = post(http, cases.CASES, {"title": "Unconfirmed exercise"}, status=201)
        path = cases.CASES + "/" + case["id"] + "/workbench/work"
        base = dict(expected_revision=1, generation=0, access_revision=None, action="state", payload={})
        grant = post(http, path, base)["access_revision"]
        task = post(http, path, dict(base, action="task_preview", access_revision=grant, payload=dict(
            profile="local", expected_revision=1, expected_generation=0)))["result"]
    with engine.begin() as conn:
        conn.execute(text("""UPDATE workbench_tasks SET status='running', deadline=clock_timestamp()-interval '1 minute',
            lease_id=:lease WHERE owner_id=:owner AND id=:id"""), dict(lease=uuid4(), owner=owner, id=task["id"]))
        conn.execute(text("""UPDATE case_grants SET review_epoch=gen_random_uuid()
            WHERE principal_id=:owner AND case_id=:case"""), dict(owner=owner, case=case["id"]))
    with client(profile, Witness()) as http, patch("services.api.workbench.health.space", return_value=50):
        post(http, path, base, status=503)
        rows = cases.ok(http.get("/api/v1/workbench/unsettled"), 200, "minimal listing").json()
        cases.require(dict(id=case["id"], revision=1) in rows, "lost task discoverable")
        payload = dict(id=task["id"])
        post(http, path, dict(base, action="task_settle", access_revision=grant, payload=payload), status=409)
        fresh = post(http, path, dict(base, action="recovery"))
        active, = fresh["result"]["tasks"]
        cases.require(active.keys() == {"id", "status", "deadline"} and active["id"] == task["id"], "no prior outputs")
        result = post(http, path, dict(base, action="task_settle", access_revision=fresh["access_revision"],
                                      payload=payload))["result"]
        cases.require(result == dict(generation=0, tasks=[], leases=[]), "cleanup without receipt")

"""Exact Workbench mount with a real disposable PostgreSQL case store."""
from contextlib import contextmanager
from unittest.mock import patch

from fastapi.testclient import TestClient

from infra.core import migrate
from services.api import db
from services.api.app import create_app
from services.api.workbench import access
from tests.integration.core import group1_cases as cases, group4_review as review
from tests.integration.core.group3_defense import BINDING, Witness, post


@contextmanager
def client(profile, witness, history=lambda: True):
    settings, engine, owner, token = profile
    app = create_app(settings, runtime_engine=engine, expected_migration=db.GROUP5_MIGRATION,
                     group1_principal_id=owner, defense_owner=witness, workbench_history=history)
    with TestClient(app, headers={"Authorization": "Bearer " + token, "X-OmniForge-Principal": str(owner),
                                  "X-OmniForge-Owner-Binding": BINDING}) as http:
        yield http
    cases.require(engine.pool.checkedout() == 0, "workbench pool settlement")


def journey(profile):
    witness = Witness()
    ok, check = cases.ok, cases.require
    route = "/api/v1/workbench/status"
    with client(profile, witness) as http:
        flags = ok(http.get("/api/v1/capabilities"), 200, "capabilities").json()["features"]
        check(all(flags[x]["status"] == "available" for x in ("review", "defense", "workbench")), "flags")
        check("personal_investigations" not in flags, "no provider")
        status = ok(http.get(route), 200, "owner status")
        states = {x["id"]: x["state"] for x in status.json()["services"]}
        check(all(states[key] == "ready" for key in ("history", "core", "storage")), "ready")
        check(states["ai"] == "parked" and states["telemetry"] == "disabled", "default off")
        check("no-store" in status.headers["cache-control"], "uncached")
        test_case = post(http, cases.CASES, {"title": "Low space audit"}, status=201)
        path = cases.CASES + "/" + test_case["id"]
        pin = review.attach(http, path, 1, "test.txt", b"Review ready")
        with patch("services.api.workbench.health.space", return_value=255):
            ok(http.get("/api/v1/artifacts/" + pin["association_id"] + "/ranges",
                        params={"start_byte": 0, "end_byte": 2}), 503, "unlogged range blocked")
            post(http, cases.CASES, {"title": "Blocked by capacity"}, status=503)
        ok(http.get(route, headers={"X-OmniForge-Owner-Binding": "x"}), 401, "invalid session")
        witness.live = False
        ok(http.get(route), 401, "logout")
    witness = Witness()

    def lost():
        witness.live = False
        return True

    with client(profile, witness, lost) as http:
        ok(http.get(route), 401, "changed during probe")
    package = review.journey(profile, client=client)
    from sqlalchemy import text
    with client(profile, Witness()) as http:
        operator = db.engine_for(profile[0])

        def rotate_during_admission(root):
            with operator.begin() as conn:
                access.rotate(conn, access.current(conn, profile[2]))
            return True

        try:
            with patch("services.api.workbench.health.writable", side_effect=rotate_during_admission):
                post(http, cases.CASES, {"title": "Retired owner"}, status=403)
            with operator.connect() as conn:
                check(not conn.execute(text("SELECT 1 FROM cases WHERE title='Retired owner'")).first(),
                      "no unauthorized publication")
            ok(http.get(cases.CASES), 403, "retired workspace")
        finally:
            operator.dispose()
    with client(profile, Witness()) as http:
        ok(http.get(cases.CASES), 200, "rotated workspace reopened")
    return package


def restore(profile, package):
    review.restore(profile, package, client=client)


def main():
    ci = cases.ci
    root, settings, url, container = ci.ci_environment()
    cluster = ci.prove_same_cluster(settings, container)
    with cases.profile(root, url, container, cluster) as profile:
        migrate.upgrade(migrate.GROUP5, settings=profile[0], engine=profile[1])
        with profile[1].begin() as conn:
            access.provision(conn, profile[2])
        package = journey(profile)
    with cases.profile(root, url, container, cluster) as target:
        migrate.upgrade(migrate.GROUP5, settings=target[0], engine=target[1])
        with target[1].begin() as conn:
            access.provision(conn, target[2])
        restore(target, package)
    print("Workbench owner, health, case, recovery, restart and revocation passed")


if __name__ == "__main__":
    main()

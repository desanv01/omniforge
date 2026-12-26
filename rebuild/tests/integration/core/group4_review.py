"""Linked case through an actual paired app in an isolated PostgreSQL profile."""
from contextlib import contextmanager
from hashlib import sha256
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import text

from infra.core import migrate
from services.api import db
from services.api.app import create_app
from tests.integration.core import group1_cases as cases
from tests.integration.core.group3_defense import BINDING, Witness, post


@contextmanager
def client(profile, witness):
    settings, engine, owner, token = profile
    app = create_app(settings, runtime_engine=engine, expected_migration=db.GROUP4_MIGRATION,
                     group1_principal_id=owner, defense_owner=witness)
    with TestClient(app, headers={"Authorization": "Bearer " + token, "X-OmniForge-Principal": str(owner),
                                  "X-OmniForge-Owner-Binding": BINDING}) as http:
        yield http
    cases.require(engine.pool.checkedout() == 0, "review pool settlement")


def attach(http, path, revision, name, data):
    r = http.post(path + "/artifacts", params={"expected_revision": revision},
                  files={"file": (name, data, "text/plain")}, headers={"Idempotency-Key": str(uuid4())})
    row = cases.ok(r, 201, "attach").json()
    start = data.rindex(b"Review ready")
    return {"association_id": row["id"], "association_revision": row["revision"], "sha256": row["sha256"],
            "start_byte": start, "end_byte": start + len(b"Review ready")}


def journey(profile):
    _, engine, owner, _ = profile
    witness = Witness()
    ok, check = cases.ok, cases.require
    with client(profile, witness) as http:
        flags = ok(http.get("/api/v1/capabilities"), 200, "capabilities").json()["features"]
        check(all(flags[key]["status"] == "available" for key in ("review", "defense")), "edition")
        case = post(http, cases.CASES, {"title": "Training handbook"}, status=201)
        path = cases.CASES + "/" + case["id"]
        other = post(http, cases.CASES, {"title": "Unrelated case"}, status=201)
        second = cases.CASES + "/" + other["id"]
        url = path + "/review/links"
        ok(http.get(path + "/defense/overview"), 200, "preserved Defense")
        page = attach(http, path, 1, "handbook.html", "<p>Review ready</p>\r\n<p>Café · Review ready</p>".encode())
        source = attach(http, path, 2, "handbook.py", 'a = "Review ready"\nb = "Café · Review ready"\n'.encode())
        ok(http.get(path + "/recovery-review?expected_revision=3"), 200, "before link")
        access = ok(http.get(url), 200, "initial access").json()["access_revision"]
        body = dict(expected_revision=3, access_revision=access, reason="Check the second status label.", page=page, member=source)
        post(http, url, dict(body, expected_revision=2), status=409)
        other_access = ok(http.get(second + "/review/links"), 200, "other case").json()["access_revision"]
        post(http, second + "/review/links", dict(body, expected_revision=1, access_revision=other_access), status=404)
        # Recreating a grant cannot authorize a request pinned before revocation.
        with engine.begin() as conn:
            params = {"case": case["id"], "owner": owner}
            conn.execute(text("DELETE FROM case_grants WHERE case_id=:case AND principal_id=:owner"), params)
            conn.execute(text("INSERT INTO case_grants(case_id,principal_id,can_write) VALUES (:case,:owner,true)"), params)
        post(http, url, body, status=409)
        body["access_revision"] = ok(http.get(url), 200, "fresh selection").json()["access_revision"]
        check(body["access_revision"] != access, "grant generation")
        key = str(uuid4())
        saved = post(http, url, body, key, 201)
        check(saved["schema_version"] == 1 and saved["case_revision"] == 3, "link revision")
        for side, pin in (("page", page), ("member", source)):
            rec = saved[side]
            check(rec["text"] == "Review ready" and rec["start_byte"] == pin["start_byte"]
                  and rec["passage_sha256"] == sha256(b"Review ready").hexdigest(), "exact linked passage")
        check(post(http, url, body, key, 201) == saved, "idempotent save")
        post(http, url, dict(body, reason="Different."), key, 409)
        for route in ("/package", "/recovery-review?expected_revision=3"):
            denied = ok(http.get(path + route), 409, "no lossy package")
            check(b"review_package_required" in denied.content, "explain export limit")
        attach(http, path, 3, "extra.txt", b"Review ready")
    with client(profile, witness) as http:
        detail = url + "/" + saved["id"]
        check(ok(http.get(detail), 200, "reopen").json() == saved, "preserved passages")
        check(ok(http.get(url), 200, "list").json()["items"] == [saved], "one link")
        ok(http.get(second + "/review/links/" + saved["id"]), 404, "foreign link")
        witness.live = False
        ok(http.get(detail), 401, "expired owner")
        witness.live = True
        grant = {"case": case["id"], "owner": owner}
        with engine.begin() as conn:
            conn.execute(text("UPDATE case_grants SET can_write=false WHERE case_id=:case AND principal_id=:owner"), grant)
        ok(http.get(detail), 200, "read only")
        post(http, url, body, key, 403)
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM case_grants WHERE case_id=:case AND principal_id=:owner"), grant)
        for endpoint in (url, detail):
            denied = ok(http.get(endpoint), 403, "revoked link")
            check(b"Review ready" not in denied.content and saved["id"] not in denied.text, "revocation privacy")


def main():
    ci = cases.ci
    root, settings, url, container = ci.ci_environment()
    cluster = ci.prove_same_cluster(settings, container)
    with cases.profile(root, url, container, cluster) as profile:
        migrate.upgrade(migrate.GROUP3, settings=profile[0], engine=profile[1])
        migrate.upgrade(migrate.GROUP4, settings=profile[0], engine=profile[1])
        journey(profile)
    print("Review migration, exact links, replay, restart and revocation passed")


if __name__ == "__main__":
    main()

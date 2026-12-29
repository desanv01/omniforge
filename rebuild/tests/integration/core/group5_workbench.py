"""Exact Workbench mount with a real disposable PostgreSQL case store."""
from contextlib import contextmanager
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import text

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


def final_owner_refusal(profile, http, path, pin, witness):
    settings, engine, owner, _ = profile
    key = str(uuid4())
    staging = settings.artifact_root / "staging"

    def state():
        with engine.connect() as conn:
            counts = conn.execute(text("""SELECT
                (SELECT count(*) FROM cases),
                (SELECT count(*) FROM case_grants),
                (SELECT count(*) FROM case_notes),
                (SELECT count(*) FROM artifact_associations),
                (SELECT count(*) FROM idempotency WHERE principal_id=:p),
                (SELECT revision FROM cases WHERE id=:c)"""),
                {"p": owner, "c": path.rsplit("/", 1)[1]}).one()
        return tuple(counts), set(staging.glob("*"))

    before = state()
    try:
        witness.until = witness.probes + 1
        post(http, cases.CASES, {"title": "Interrupted creation"}, status=401)
        witness.until = witness.probes + 1
        post(http, path + "/notes", dict(pin, expected_revision=2, text="Interrupted note"), key, 401)
        witness.until = witness.probes + 2
        response = http.post(path + "/artifacts", params={"expected_revision": 2},
                             files={"file": ("interrupted.txt", b"Test", "text/plain")},
                             headers={"Idempotency-Key": str(uuid4())})
        cases.ok(response, 401, "expired upload reservation")
    finally:
        witness.until = None
    cases.require(before == state(), "denial rolls back all rows, stage and revision")
    receipt = cases.ok(http.get(path + "/note-receipt", headers={"Idempotency-Key": key}),
                       200, "uncommitted operation").json()
    cases.require(receipt == dict(items=[], case_revision=2, operation_note_id=None), "no orphan receipt")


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
        final_owner_refusal(profile, http, path, pin, witness)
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


def portable_journey(profile, base):
    from datetime import datetime, timezone
    from hashlib import sha256
    from uuid import uuid4
    from services.api.defense.engine_inputs import encoded
    from services.api.review import envelope as v4
    from services.api.workbench import envelope, journal, portable
    from tests.integration.core import group3_recovery as recovery

    package, _, _, _ = v4.decode(base)
    case = package.snapshot.case
    origin = package.snapshot.origins[0]
    data = dict(association_id=str(origin.id), association_revision=origin.revision,
                sha256=origin.sha256, start_byte=0, end_byte=3,
                passage_sha256=sha256(package.blobs[origin.sha256][:3]).hexdigest(), text="Checked text")
    record = dict(id=str(uuid4()), case_revision=case.revision, generation=1, references=[],
                  kind="research_note", created_at=datetime.now(timezone.utc).isoformat(), data=data)

    def frame(entry):
        return envelope.frame(base, encoded(portable.build(case.id, case.revision, [entry])))

    raw = frame(record)
    with client(profile, Witness()) as http:
        recovery._send(http, frame(dict(record, data=dict(data, passage_sha256="0" * 64))), status=422)
        from sqlalchemy import text
        with profile[1].connect() as conn:
            cases.require(conn.execute(text("""SELECT NOT EXISTS(SELECT FROM cases)
                AND NOT EXISTS(SELECT FROM workbench_records)
                AND NOT EXISTS(SELECT FROM case_restore)""")).scalar_one(), "no destination reservation")
        proof = recovery._send(http, raw)
        cases.require(proof["format"] == "omniforge-case-v5" and proof["workbench_entries"] == 1, "v5 preview")
        digest = sha256(raw).hexdigest()
        install = journal.install

        def interrupt(*args):
            install(*args)
            raise OSError("fixture failed before commit")

        with patch.object(journal, "install", side_effect=interrupt):
            recovery._send(http, raw, confirm=digest, status=503)
        recovery._empty(profile)
        result = recovery._send(http, raw, confirm=digest, status=201)
        cases.require(result == recovery._send(http, raw, confirm=digest, status=201), "v5 restore replay")
        path = cases.CASES + "/" + result["id"]
        after = recovery.review(http, path, case.revision)
        wire = recovery.download(http, path, after)
        cases.require(after["workbench_sha256"] == proof["workbench_sha256"] and
                      envelope.decode(wire)[4] == envelope.decode(raw)[4], "v5 semantic re-export")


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
    with cases.profile(root, url, container, cluster) as target:
        migrate.upgrade(migrate.GROUP5, settings=target[0], engine=target[1])
        with target[1].begin() as conn:
            access.provision(conn, target[2])
        portable_journey(target, package)
    print("Workbench owner, health, case, recovery, restart and revocation passed")


if __name__ == "__main__":
    main()

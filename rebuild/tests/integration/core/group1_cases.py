"""Synthetic 0011 application journey in two new postgres-core CI databases.

The hosted service owns both allocations until job teardown. No caller-supplied
destination, service launch, real credentials, external HTTP or schema downgrade.
"""
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from tempfile import mkdtemp
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import text

from infra.core import migrate
from services.api import case_restore, db
from services.api.app import create_app
from services.api.settings import Settings
from tests.integration.operations import run_backup_restore as ci

CASES = "/api/v1/cases"
RESTORE = CASES + "/restore"
ORIGINAL = "λ repeat\r\n東京 repeat\n".encode()


def require(condition, stage):
    if not condition:
        raise AssertionError("Group 1 check failed at " + stage)


@contextmanager
def profile(root, url, container, cluster):
    name = "omniforge_rebuild_group1_" + uuid4().hex
    ci.sql(container, ci.DATABASE, 'CREATE DATABASE "' + name + '" TEMPLATE template0', "allocate_group1")
    expected = ci.socket_identity(container, name, cluster)
    workspace = Path(mkdtemp(prefix="group1-", dir=root))
    settings = Settings(url.set(database=name).render_as_string(hide_password=False),
                        ci.prepare_root(workspace, "originals"))
    engine = db.engine_for(settings)
    principal = uuid4()
    token = "synthetic-case:" + str(uuid4())
    try:
        with engine.connect() as conn:
            identity = conn.execute(text("""SELECT current_database(),current_user,session_user,
                (SELECT oid::bigint FROM pg_database WHERE datname=current_database()),
                (SELECT system_identifier::text FROM pg_control_system())""")).one()
            require(tuple(identity) == (name, ci.USER, ci.USER, expected["database_oid"], cluster),
                    "database identity")
        migrate.upgrade(migrate.GROUP1, settings=settings, engine=engine)
        with engine.begin() as conn:
            require(db.migration_at(conn) == db.GROUP1_MIGRATION, "schema")
            conn.execute(text("INSERT INTO principals(id,label,token_hash) VALUES(:p,:label,:hash)"),
                         {"p": principal, "label": "Synthetic " + str(principal),
                          "hash": sha256(token.encode()).hexdigest()})
        yield settings, engine, principal, token
    finally:
        checked_out = engine.pool.checkedout()
        engine.dispose()
        require(checked_out == 0, "pool settlement")


@contextmanager
def client(profile_data):
    settings, engine, principal, token = profile_data
    app = create_app(settings, runtime_engine=engine, expected_migration=db.GROUP1_MIGRATION,
                     group1_principal_id=principal)
    with TestClient(app, headers={"Authorization": "Bearer " + token,
                                 "X-OmniForge-Principal": str(principal)}) as http:
        yield http
    require(engine.pool.checkedout() == 0, "app settlement")


def ok(response, status, stage):
    require(response.status_code == status, stage + " HTTP " + str(response.status_code))
    require(response.headers.get("cache-control") == "private, no-store" and
            response.headers.get("x-request-id"), stage + " privacy")
    return response


def source_case(source):
    with client(source) as http:
        ok(http.get(CASES, headers={"X-OmniForge-Principal": str(uuid4())}), 403, "wrong pairing")
        body = {"title": "Fresh case", "objective": "Cite the second occurrence"}
        for _ in range(2):
            response = ok(http.post(CASES, json=body, headers={"Idempotency-Key": "create"}), 201, "create")
        case = response.json()
        require(http.get(CASES).json()["items"] == [case], "one case")
        path = CASES + "/" + case["id"]
        origins = []
        for index, (name, data) in enumerate((("report.txt", ORIGINAL), ("events.jsonl", b'{"id":1}\n'),
                                              ("repeated.txt", ORIGINAL))):
            response = http.post(path + "/artifacts", params={"expected_revision": index + 1},
                                 files={"file": (name, data, "text/plain")},
                                 headers={"Idempotency-Key": "attach-" + str(index)})
            origin = ok(response, 201, "upload").json()
            require(origin["publication_status"] == "committed", "committed upload")
            origins.append(origin)
        require(len({a["id"] for a in origins}) == 3 and len({a["artifact_id"] for a in origins}) == 2,
                "distinct origins")
        start = ORIGINAL.rindex(b"repeat")
        note = dict(expected_revision=4, association_id=origins[2]["id"],
                    association_revision=origins[2]["revision"], sha256=sha256(ORIGINAL).hexdigest(),
                    start_byte=start, end_byte=start + 6, text="Check the repeated phrase.")
        for _ in range(2):
            saved = ok(http.post(path + "/notes", json=note, headers={"Idempotency-Key": "note"}),
                       201, "create note").json()
        require(saved["passage_sha256"] == sha256(b"repeat").hexdigest() and
                saved["status"] == "unverified" and saved["resolved"], "exact resolved citation")
        ok(http.post(path + "/notes", json=note, headers={"Idempotency-Key": "other"}), 409, "stale note")
    with client(source) as http:
        require(ok(http.get(path + "/notes"), 200, "reopen").json()["items"] == [saved], "one saved note")
        ok(http.get(path + "/package?expected_revision=4"), 409, "stale export")
        report = ok(http.get(path + "/report.md?expected_revision=5"), 200, "Markdown")
        require(saved["text"].encode() in report.content, "report note")
        package = ok(http.get(path + "/package?expected_revision=5"), 200, "package").content
        with source[1].begin() as conn:
            conn.execute(text("DELETE FROM case_grants WHERE case_id=:id AND principal_id=:p"),
                         {"id": case["id"], "p": source[2]})
        for suffix in ("notes", "package", "report.md"):
            ok(http.get(path + "/" + suffix), 403, "revocation")
        ok(http.post(path + "/notes", json=note, headers={"Idempotency-Key": "note"}), 403, "revoked replay")
    return path, saved, package


def recover(destination, path, saved, package):
    headers = {"Content-Type": "application/json"}
    with client(destination) as http:
        altered = package.replace(b"Fresh case", b"Wrong case")
        require(altered != package, "tamper input")
        ok(http.post(RESTORE + "/preview", content=altered, headers=headers), 422, "changed metadata")
        preview = ok(http.post(RESTORE + "/preview", content=package, headers=headers), 200, "preview").json()
        require((preview["artifacts"], preview["associations"], preview["notes"]) == (2, 3, 1)
                and preview["sha256"] == sha256(package).hexdigest(), "inventory")
        headers.update({"X-OmniForge-Package-SHA256": preview["sha256"], "Idempotency-Key": "restore"})
        ok(http.post(RESTORE, content=altered, headers=headers), 409, "confirmation")
        # Interrupt after actual first publication. No domain rows can be visible.
        publish = case_restore._stage

        def interrupted(*args):
            publish(*args)
            raise OSError("synthetic interruption")

        with patch.object(case_restore, "_stage", side_effect=interrupted):
            pending = ok(http.post(RESTORE, content=package, headers=headers), 503, "pending")
        require(pending.json()["code"] == "restore_pending" and not http.get(CASES).json()["items"],
                "hidden pending restore")
        ok(http.post(CASES, json={"title": "Blocked"}, headers={"Idempotency-Key": "blocked"}),
           409, "reserved destination")
    with client(destination) as http:
        for key in ("restore", "restore", "exact-replay"):
            headers["Idempotency-Key"] = key
            ok(http.post(RESTORE, content=package, headers=headers), 201, "resume or replay")
        require(len(http.get(CASES).json()["items"]) == 1, "no duplicates")
        require(http.get(path + "/notes").json()["items"] == [saved], "original note and provenance")
        selection = http.get("/api/v1/artifacts/" + saved["association_id"] + "/ranges",
                             params={"start_byte": saved["start_byte"], "end_byte": saved["end_byte"]})
        require(ok(selection, 200, "range").content == b"repeat", "restored passage")
        require(ok(http.get(path + "/package"), 200, "re-export").content == package, "exact re-export")
    with destination[1].connect() as conn:
        grants = conn.execute(text("SELECT principal_id,can_write FROM case_grants")).all()
        require(grants == [(destination[2], True)], "only destination authority")


def main():
    root, settings, url, container = ci.ci_environment()
    cluster = ci.prove_same_cluster(settings, container)
    with profile(root, url, container, cluster) as source:
        data = source_case(source)
    with profile(root, url, container, cluster) as destination:
        recover(destination, *data)
    print("Group 1 paired cases, notes, revocation and isolated restore passed")


if __name__ == "__main__":
    main()

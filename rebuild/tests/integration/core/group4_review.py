"""Linked case through an actual paired app in an isolated PostgreSQL profile."""
from contextlib import contextmanager
from hashlib import sha256
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import text

from infra.core import migrate
from services.api import db
from services.api.app import create_app
from tests.integration.core import group1_cases as cases, group3_recovery as recovery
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


def workspace(http, path, access, revision, version, action, payload, *, status=200, key=None):
    request = dict(expected_revision=revision, access_revision=access, version=version, action=action, payload=payload)
    return post(http, path + "/review/work", request, key=key, status=status)


def recording(http, path, engine):
    access = cases.ok(http.get(path + "/review/links"), 200, "review grant").json()["access_revision"]

    def work(version, action, payload, **kwargs):
        return workspace(http, path, access, 1, version, action, payload, **kwargs)

    supplied = {"kind": "html", "name": "guide.html", "content": "<p>Review ready</p>", "retain_bodies": False}
    initial = work(0, "state", {})
    cases.require(initial["result"]["items"] == [], "initial records")
    denial = work(0, "preview", supplied)["result"]
    work(0, "decline", {"approval_id": denial["approval_id"]})
    cases.require(not work(0, "state", {})["result"]["items"], "decline is inert")
    pending = work(1, "preview", supplied)["result"]
    def accept(pre, data):
        return dict(approval_id=pre["approval_id"], digest=pre["digest"], submission=data)
    work(1, "admit", accept(pending, dict(supplied, name="altered.html")), status=409)
    with engine.begin() as conn:
        conn.execute(text("UPDATE review_actions SET deadline=now() WHERE id=:id"), {"id": pending["approval_id"]})
    work(1, "admit", accept(pending, supplied), status=409)
    work(1, "decline", {"approval_id": pending["approval_id"]}, status=409)
    live = work(1, "preview", supplied)["result"]
    key = str(uuid4())
    approved = accept(live, supplied)
    saved = work(1, "admit", approved, key=key)
    cases.require(saved == work(1, "admit", approved, key=key), "receipt after reconnect")
    work(1, "admit", dict(approved, digest="a"*64), key=key, status=409)
    work(2, "admit", approved, status=409)
    row = work(0, "state", {})["result"]["items"][0]
    cases.require(row["data"]["text"] == supplied["content"] and row["id"] == saved["result"]["id"], "exact page")
    work(2, "archive", saved["result"])
    work(3, "unarchive", saved["result"])
    work(4, "remove", saved["result"])
    cases.require(not work(0, "state", {})["result"]["items"], "removed")
    # Negative zero is normalized by PostgreSQL numeric. Verify it survives the journal digest.
    har = dict(kind="har", name="sample.har", retain_bodies=False, content=(
        '{"log":{"version":"1.2","entries":[{"time":-0.0,"request":{"method":"GET",'
        '"url":"https://training.invalid/start"},"response":{"status":200,"content":{}}}]}}'))
    capture = work(5, "preview", har)["result"]
    work(5, "admit", accept(capture, har))
    cases.require(work(0, "state", {})["result"]["items"][0]["data"]["exchanges"][0]["duration_ms"] == 0,
                  "round trip normalized duration")
    obs = work(6, "preview", {"kind": "example"})["result"]
    work(6, "cancel", {"approval_id": obs["approval_id"]})
    work(7, "observe", dict(approval_id=obs["approval_id"], digest=obs["digest"]), status=409)


def source_journey(http, path, engine, pin, link):
    access = cases.ok(http.get(path + "/review/links"), 200, "source grant").json()["access_revision"]

    def work(version, action, payload, **kwargs):
        return workspace(http, path, access, 3, version, action, payload, **kwargs)["result"] if (
            kwargs.get("status", 200) == 200) else workspace(http, path, access, 3, version, action, payload, **kwargs)

    supplied = {key: pin[key] for key in ("association_id", "association_revision", "sha256")}
    selection = dict(mode="files", repository="Handbook", revision=None, origins=[supplied])
    manifest = work(0, "source_preview", selection)
    work(0, "source_commit", dict(selection, manifest_sha256="0"*64), status=409)
    snapshot = work(0, "source_commit", dict(selection, manifest_sha256=manifest["manifest_sha256"]))["id"]
    source = dict(snapshot_id=snapshot, member_id=manifest["members"][0]["id"])
    excerpt = work(1, "source_locate", dict(source, text="Review ready", occurrence=2))
    cases.require(excerpt["start_byte"] == pin["start_byte"], "second exact source passage")
    scan = work(1, "source_scan", dict(snapshot_id=snapshot))["id"]
    rows = work(0, "state", {})["items"]
    finding = rows[-1]["data"]["findings"][0]
    contrary = {**source, **{k: excerpt[k] for k in ("start_byte", "end_byte", "passage_sha256")}}
    decision = dict(scan_id=scan, finding_id=finding["id"], revision=1, severity="low",
                    status="disputed", reason="The second label may describe another version.", contradiction=contrary)
    work(2, "source_review", decision)
    work(3, "source_review", decision, status=409)
    work(3, "source_review", dict(decision, revision=2, status="retest", contradiction=None))
    rows = work(0, "state", {})["items"]
    cases.require([r["kind"] for r in rows] == ["snapshot", "scan", "decision", "decision"], "decision history")
    edit = dict(**source, parent_id=None, base_sha256=pin["sha256"], reason="Name the dependency.",
                edits=[{"start_byte": 17, "end_byte": 18, "replacement": "sqrt"}])
    draft = work(4, "edit_draft", edit)["id"]
    data = dict(edit, draft_id=draft)
    changed = work(5, "edit_preview", data)
    work(5, "edit_publish", dict(data, preview_sha256="0"*64), status=409)
    publishing = dict(data, preview_sha256=changed["preview_sha256"])
    retry = str(uuid4())
    copy = work(5, "edit_publish", publishing, key=retry)["id"]
    cases.require(work(5, "edit_publish", publishing, key=retry)["id"] == copy, "publication retry")
    work(5, "edit_draft", edit, status=409)
    detached = work(6, "edit_open", dict(source, copy_id=copy))
    cases.require(detached["text"].startswith("from math import sqrt"), "independent candidate")
    rollback = dict(**source, parent_id=copy, target_id=None, reason="Verify the original.")
    old = work(6, "edit_rollback_preview", rollback)
    restored = work(6, "edit_rollback", dict(rollback, preview_sha256=old["preview_sha256"]))["id"]
    for identity in (None, restored):
        cases.require(work(7, "edit_open", dict(source, copy_id=identity))["sha256"] == pin["sha256"],
                      "original digest")
    asset = work(7, "relation_asset", dict(label="Handbook", aliases=[], provenance="declared",
                 observed_at=None, freshness="unknown", status="unresolved", reason="Training document"))["id"]
    left = work(8, "relation_anchor", dict(kind="link", id=link, side="page"))["id"]
    right = work(9, "relation_anchor", dict(kind="finding", id=scan, finding_id=finding["id"]))["id"]
    selection = work(10, "relation_select", dict(label="Selected", node_ids=[asset, left, right]))["id"]
    statement = dict(selection_id=selection, source=asset, target=left, predicate="references",
                     provenance="declared", status="unresolved", reason="Review both independent observations.",
                     citations=[dict(id=left, stance="support"), dict(id=right, stance="contradiction")],
                     valid_from=None, valid_until=None, previous_id=None)
    edge = work(11, "relation_declare", statement)["id"]
    query = dict(selection_id=selection, root=asset, radius=1, predicate=None, status=None)
    view = work(12, "relation_view", query)
    cases.require(sha256(view["payload"].encode()).hexdigest() == view["reportSha256"]
                  and edge in view["payload"], "traversal and payload pin")
    verify = dict(query, reportSha256=view["reportSha256"], report_sha256=view["report_sha256"])
    work(12, "relation_verify", verify)
    for key in ("reportSha256", "report_sha256"):
        work(12, "relation_verify", dict(verify, **{key: "0"*64}), status=409)
    redacted = work(12, "report", {})
    cases.require(redacted["counts"]["copies"] == 2 and "Handbook" not in str(redacted), "report privacy")
    proof = recovery.review(http, path, 3)
    cases.require(proof["format"] == "omniforge-case-v4" and proof["review_entries"] == 11, "v4 counts")
    package = recovery.download(http, path, proof)
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM review_locations WHERE record_id=:id"), {"id": right})
    work(12, "relation_verify", verify, status=409)
    recovery.download(http, path, proof, status=409)
    access = cases.ok(http.get(path + "/review/links"), 200, "new scope").json()["access_revision"]
    hidden = work(12, "relation_view", query)
    cases.require(right not in hidden["payload"] and edge not in hidden["payload"], "hidden evidence omitted")
    # Removing access to the deterministic destination must not turn a repeat write into a SQL error.
    for item in [rows[-1], rows[1]]:
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM review_locations WHERE record_id=:record AND case_id=:case"),
                         {"record": item["id"], "case": path.rsplit("/", 1)[-1]})
        access = cases.ok(http.get(path + "/review/links"), 200, "renew grant").json()["access_revision"]
        if item["kind"] == "decision":
            work(12, "source_review", dict(decision, revision=2), status=404)
        else:
            work(12, "source_scan", dict(snapshot_id=snapshot), status=404)


    return package


def restore(profile, package, *, client=client):
    from unittest.mock import patch
    from services.api.review import portable
    digest = sha256(package).hexdigest()
    with client(profile, Witness()) as http:
        from services.api.review import envelope
        from services.api.defense.engine_inputs import encoded
        recovery._send(http, package[:-1]+b"!", status=422)
        offset = package.index(envelope.BASE) + len(envelope.BASE)
        _, _, _, appendix = envelope.decode(package)
        broken = appendix["links"][0]
        broken["page_sha256"] = "0"*64
        for item in (broken, appendix):
            del item["sha256"]
            item["sha256"] = portable._hash(item)
        import json
        length = json.loads(package[len(envelope.PREFIX):offset-len(envelope.BASE)])["base_bytes"]
        forged = envelope.frame(package[offset:offset+length], encoded(appendix))
        recovery._send(http, forged, status=422)
        with profile[1].connect() as c:
            cases.require(not c.execute(text("SELECT EXISTS(SELECT FROM case_restore)")).scalar_one(),
                          "invalid history did not reserve destination")
            cases.require(not c.execute(text("SELECT EXISTS(SELECT FROM cases) OR EXISTS(SELECT FROM case_grants)"
                                             " OR EXISTS(SELECT FROM artifacts)")).scalar_one(), "empty destination")
        proof = recovery._send(http, package)
        cases.require(proof["sha256"] == digest and proof["format"] == "omniforge-case-v4", "restore pin")
        recovery._send(http, package, confirm="0"*64, status=409)
        original = portable.install

        def interrupted(*args):
            original(*args)
            raise OSError("synthetic interruption")

        with patch.object(portable, "install", side_effect=interrupted):
            recovery._send(http, package, confirm=digest, status=503)
        recovery._empty(profile)
        result = recovery._send(http, package, confirm=digest, status=201)
        replay = recovery._send(http, package, confirm=digest, status=201)
        cases.require(replay == result, "restore retry")
        path = cases.CASES + "/" + result["id"]
        after = recovery.review(http, path, 3)
        cases.require(after["review_sha256"] == proof["review_sha256"], "verified semantic recovery")
        page = cases.ok(http.get(path + "/review/links"), 200, "restored access").json()
        cases.require(len(page["items"]) == 1, "restored citation")


def journey(profile, *, client=client):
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
        recording(http, second, engine)
        url = path + "/review/links"
        ok(http.get(path + "/defense/overview"), 200, "preserved Defense")
        page = attach(http, path, 1, "handbook.html", "<p>Review ready</p>\r\n<p>Café · Review ready</p>".encode())
        source = attach(http, path, 2, "handbook.py", 'from math import *\na = "Review ready"\nb = "Café · Review ready"\n'.encode())
        early = recovery.review(http, path, 3)
        ok(http.get(path + "/report.md"), 409, "redacted reports only")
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
        fresh = recovery.review(http, path, 3)
        check(early["sha256"] == fresh["sha256"] and early["confirmation"] != fresh["confirmation"],
              "download approval pinned to grant")
        recovery.download(http, path, early, status=409)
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
        snapshot = ok(http.get(path + "/review/relationships"), 200, "relationship page").json()
        check(snapshot["links"] == ok(http.get(url), 200, "checked links").json()
              and snapshot["links"]["items"] == [saved]
              and snapshot["state"]["access_revision"] == body["access_revision"]
              and snapshot["state"]["case_revision"] == 3
              and "relation_options" in snapshot["state"]["result"], "single authorized projection")
        check(post(http, url, body, key, 201) == saved, "idempotent save")
        post(http, url, dict(body, reason="Different."), key, 409)
        for route in ("/package",):
            denied = ok(http.get(path + route), 409, "no lossy package")
            check(b"review_package_required" in denied.content, "explain export limit")
        package = source_journey(http, path, engine, source, saved["id"])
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


    return package


def legacy(profile, version):
    from services.api.review import envelope
    test = recovery.fixtures.RecoveryTests()
    test.setUp()
    raw = {1: test.base.encode(), 2: test.with_history.encode(), 3: test.wire}[version]
    with client(profile, Witness()) as http:
        proof = recovery._send(http, raw)
        cases.require(proof["format"] == f"omniforge-case-v{version}", "legacy format")
        case = recovery._send(http, raw, confirm=proof["sha256"], status=201)
        path = cases.CASES + "/" + case["id"]
        preview = recovery.review(http, path, case["revision"])
        package, appendix, _, extra = envelope.decode(recovery.download(http, path, preview))
        cases.require(package.encode() == (test.with_history if version == 2 else test.base).encode(),
                      "preserved inert history")
        cases.require(not extra["records"] and not extra["activity"] and
                      appendix.operation_count == (1 if version == 3 else 0), "no resumed operation")


def main():
    ci = cases.ci
    root, settings, url, container = ci.ci_environment()
    cluster = ci.prove_same_cluster(settings, container)
    with cases.profile(root, url, container, cluster) as profile:
        migrate.upgrade(migrate.GROUP3, settings=profile[0], engine=profile[1])
        migrate.upgrade(migrate.GROUP4, settings=profile[0], engine=profile[1])
        package = journey(profile)
    with cases.profile(root, url, container, cluster) as target:
        migrate.upgrade(migrate.GROUP4, settings=target[0], engine=target[1])
        restore(target, package)
    for version in (1, 2, 3):
        with cases.profile(root, url, container, cluster) as target:
            migrate.upgrade(migrate.GROUP4, settings=target[0], engine=target[1])
            legacy(target, version)
    print("Review migration, exact links, replay, restart and revocation passed")


if __name__ == "__main__":
    main()

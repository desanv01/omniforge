"""Personal defense through real PostgreSQL, ASGI, and the case upload path."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from hashlib import sha256
import json
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import text

from infra.core import migrate
from services.api import db
from services.api.app import create_app
from tests.integration.core import group1_cases as cases

CHECK = cases.require
BINDING = "3" * 64
START = {"field": "action", "op": "equals", "value": "start", "case_sensitive": False}
APPROVAL = {"field": "approved", "op": "equals", "value": "false", "case_sensitive": False}


def sample():
    for code in ("P1", "P2", "P3", "P4", "N1", "N2", "N3", "N4"):
        fields = {"service": "svc-" + code, "approved": code not in ("P1", "P2", "N1"),
                  "action": "start" if code in ("P1", "P2", "P3", "N1", "N2") else "stop"}
        yield {"event_id": code, "label": "attack" if code[0] == "P" else "benign", "fields": fields}


ORIGINAL = b"".join(json.dumps(e).encode() + b"\r\n" for e in sample())


class Witness:
    def __init__(self):
        self.live = True
        self.probes = 0
        self.until = None

    def __call__(self, value):
        self.probes += 1
        return self.live and value == BINDING and (self.until is None or self.probes <= self.until)


@contextmanager
def client(profile, witness=None):
    settings, engine, user, token = profile
    app = create_app(settings, runtime_engine=engine, expected_migration=db.GROUP3_MIGRATION,
                     group1_principal_id=user, defense_owner=witness or Witness())
    with TestClient(app, headers={"Authorization": "Bearer " + token, "X-OmniForge-Principal": str(user),
                                  "X-OmniForge-Owner-Binding": BINDING}) as http:
        yield http
    CHECK(engine.pool.checkedout() == 0, "pool settlement")


def post(http, path, body, key=None, status=200):
    r = http.post(path, json=body, headers={"Idempotency-Key": key or str(uuid4())})
    return cases.ok(r, status, path.rsplit("/", 1)[-1] + " expected " + str(status)).json()


def create(http, data=ORIGINAL):
    case = post(http, cases.CASES, {"title": "Eight known events"}, status=201)
    path = cases.CASES + "/" + case["id"]
    r = http.post(path + "/artifacts", params={"expected_revision": case["revision"]},
                  files={"file": ("sample.jsonl", data, "application/x-ndjson")},
                  headers={"Idempotency-Key": str(uuid4())})
    origin = cases.ok(r, 201, "attach").json()
    request = {"association_id": origin["id"], "association_revision": origin["revision"],
               "sha256": origin["sha256"], "title": "Service start review", "expected_case_revision": 2,
               "baseline": {"name": "Service start", "any": [{"all": [START]}]},
               "candidate": {"name": "Unapproved", "any": [{"all": [START, APPROVAL]}]}, "options": {}}
    return path + "/defense", request


def journey(profile):
    _, engine, user, _ = profile
    witness = Witness()
    with client(profile, witness) as http:
        features = http.get("/api/v1/capabilities").json()["features"]
        CHECK(features["defense"]["status"] == "available" and "personal_investigations" not in features, "profile")
        base, request = create(http)
        other, other_request = create(http)
        case_path = base.removesuffix("/defense")
        witness.until = witness.probes + 1
        cases.ok(http.post(case_path + "/artifacts", params={"expected_revision": 2},
                 files={"file": ("stale.txt", b"synthetic", "text/plain")},
                 headers={"Idempotency-Key": str(uuid4())}), 401, "logout during upload")
        witness.until = None
        CHECK(http.get(case_path).json()["revision"] == 2, "no upload after logout")
        comps, preview = base + "/comparisons", base + "/selections/preview"
        ok = cases.ok
        CHECK(not ok(http.get(base + "/overview"), 200, "empty").json()["comparisons"], "no history")
        for header, value, code in (("Authorization", "", 401), ("X-OmniForge-Principal", str(uuid4()), 403),
                                    ("X-OmniForge-Owner-Binding", "2" * 64, 401)):
            ok(http.post(comps, content=b"bad", headers={header: value, "Idempotency-Key": "x"}), code, header)
        post(http, other + "/comparisons", request, status=404)
        post(http, comps, {**request, "expected_case_revision": 1}, status=409)
        post(http, comps, {**request, "sha256": "0" * 64}, status=409)
        post(http, comps, {**request, "association_revision": request["association_revision"] + 1}, status=409)
        post(http, comps, {**request, "labels": []}, status=422)
        partial = {**request, "options": {"start": "2026-01-01T00:00:00Z", "end": "2026-01-02T00:00:00Z"}}
        post(http, comps, partial, status=409)
        missing = post(http, other + "/comparisons", {**other_request, "options": partial["options"],
                       "acknowledge_exclusions": True})
        CHECK(not missing["result"]["comparable"] and len(missing["result"]["excluded"]) == 8, "excluded rows")
        post(http, other + "/comparisons/" + missing["id"] + "/decisions",
             {"decision": "accept_candidate", "reason": "No rows", "expected_revision": 1}, status=409)
        ok(http.post(comps, content=b'{"a":0,"a":0}', headers={"Idempotency-Key": "bad",
                "Content-Type": "application/json"}), 422, "duplicates")
        before = post(http, preview, request, "preview")
        CHECK(post(http, preview, request, "preview") == before, "preview replay")
        post(http, preview, {**request, "title": "new"}, "preview", 409)
        with ThreadPoolExecutor(max_workers=2) as pool:
            saved, same = list(pool.map(lambda _: post(http, comps, request, "freeze"), [0, 1]))
        CHECK(saved == same and saved["prior_exposure"] and saved["result"] == before, "same immutable result")
        CHECK(len(ok(http.get(base + "/overview"), 200, "overview").json()["comparisons"]) == 1, "single winner")
        for key, expected in (("baseline", [3, 2, 2, 1]), ("candidate", [2, 1, 3, 2])):
            CHECK([before[key][k] for k in ("tp", "fp", "tn", "fn")] == expected, "counts " + key)
        CHECK({r["event_id"] for r in before["rows"] if r["changed"]} == {"P3", "N2"}, "changed identities")
        for r in before["rows"]:
            raw = ORIGINAL[r["start"]:r["end"]]
            CHECK(json.loads(raw)["event_id"] == r["event_id"] and sha256(raw).hexdigest() == r["sha256"], "citation")
        item = comps + "/" + saved["id"]
        ok(http.get(other + "/comparisons/" + saved["id"]), 404, "foreign comparison")
        decision = {"expected_revision": 1, "decision": "keep_baseline", "reason": "P3 missed.\n![x](//example.invalid)"}
        reviewed = post(http, item + "/decisions", decision, "decision")
        CHECK(reviewed["revision"] == 2 and reviewed["digest"] == saved["digest"], "review")
        CHECK(post(http, item + "/decisions", decision, "decision") == reviewed, "decision replay")
        post(http, item + "/decisions", decision, status=409)
        post(http, item + "/decisions", {**decision, "reason": "Different"}, "decision", 409)
        report = ok(http.get(base + "/reports/" + saved["id"] + ".md"), 200, "report").text
        CHECK(saved["digest"] in report and "P3" in report and "\n![x]" not in report, "inert review")
        from services.api.defense import engine as offline
        evaluate = offline.compare

        def revoke(*args, **kwargs):
            CHECK(engine.pool.checkedout() == 0, "no locks during scoring")
            result = evaluate(*args, **kwargs)
            witness.live = False
            return result

        with patch.object(offline, "compare", side_effect=revoke):
            post(http, item + "/rerun", {"expected_revision": 2}, "revoked", 401)
        witness.live = True
        CHECK(len(http.get(base + "/overview").json()["comparisons"]) == 1, "logout rollback")
        witness.live = False
        ok(http.get(item), 401, "session ended")
        post(http, cases.CASES, {"title": "Revoked"}, status=401)
        ok(http.get("/api/v1/artifacts/" + request["association_id"] + "/ranges?start_byte=0&end_byte=1"),
           401, "expired original")
        witness.live = True

    with client(profile) as http:
        with patch("services.api.defense.engine.compare", side_effect=AssertionError("unexpected evaluation")):
            CHECK(ok(http.get(item), 200, "reopen").json() == reviewed, "reopen without evaluation")
        rerun = post(http, item + "/rerun", {"expected_revision": 2}, "explicit")
        CHECK(rerun["id"] != reviewed["id"] and rerun["rerun_of"] == reviewed["id"]
              and rerun["digest"] == saved["digest"] and rerun["result"] == before, "explicit rerun")
        authority = {"case": reviewed["case_id"], "owner": user}
        with engine.begin() as conn:
            conn.execute(text("UPDATE case_grants SET can_write=false WHERE case_id=:case AND principal_id=:owner"),
                         authority)
        ok(http.get(item), 200, "read grant")
        CHECK(http.get(base + "/overview").json()["can_write"] is False, "read-only capability")
        post(http, comps, request, "freeze", 403)
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM case_grants WHERE case_id=:case AND principal_id=:owner"), authority)
        ok(http.get(item), 403, "revoked")
        ok(http.get(base + "/reports/" + saved["id"] + ".md"), 403, "revoked report")
        post(http, comps, request, "freeze", 403)
        ok(http.get(other + "/overview"), 200, "different case still available")
    return base, saved["digest"]


def main():
    ci = cases.ci
    root, settings, url, container = ci.ci_environment()
    cluster = ci.prove_same_cluster(settings, container)
    with cases.profile(root, url, container, cluster) as profile:
        migrate.upgrade(migrate.GROUP3, settings=profile[0], engine=profile[1])
        journey(profile)
        from tests.integration.core import group3_operations, group3_recovery, group3_research, group3_verification
        indexed, target = group3_research.journey(profile)
        group3_operations.journey(profile, indexed, target)
        online = group3_verification.journey(profile)
        group3_recovery.check_sources(profile, online)
        from tests.integration.core import group3_advisory_restore, group3_source_safety, group3_tabular, group3_trace
        group3_source_safety.journey(profile)
        group3_tabular.journey(profile)
        linked = group3_trace.journey(profile)
        advisory = group3_advisory_restore.journey(profile)
        group3_recovery.capacity(profile)
        data, base, saved = group3_recovery.export(profile)
    with cases.profile(root, url, container, cluster) as target:
        migrate.upgrade(migrate.GROUP3, settings=target[0], engine=target[1])
        group3_recovery.interrupted(target, data)
        group3_recovery.finish(target, data, base, saved)
    with cases.profile(root, url, container, cluster) as target:
        migrate.upgrade(migrate.GROUP3, settings=target[0], engine=target[1])
        group3_trace.restore(target, *linked)
    with cases.profile(root, url, container, cluster) as target:
        migrate.upgrade(migrate.GROUP3, settings=target[0], engine=target[1])
        group3_advisory_restore.restore(target, *advisory)
    for history in (False, True):
        with cases.profile(root, url, container, cluster) as prior:
            migrate.upgrade(migrate.GROUP3, settings=prior[0], engine=prior[1])
            repacked = group3_recovery.legacy(prior, history)
    with cases.profile(root, url, container, cluster) as target:
        migrate.upgrade(migrate.GROUP3, settings=target[0], engine=target[1])
        group3_recovery.reimport(target, repacked)
    print("Group 3 evidence, scoring, disclosure, history, replay, revocation and private recovery passed")


if __name__ == "__main__":
    main()

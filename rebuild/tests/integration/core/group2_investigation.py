"""Actual PostgreSQL and ASGI lifecycle, isolated cases, no real provider or store."""
from contextlib import contextmanager
from hashlib import sha256
import json
import time
from types import SimpleNamespace
from uuid import uuid4

from fastapi.testclient import TestClient

from adapters.models.flash import FlashResult, MODEL, estimate_microusd
from infra.core import migrate
from services.api import ai_runtime, db
from services.api.app import create_app
from tests.integration.core import group1_cases as cases
from tests.integration.core.ai_journal import check, exercise

AI = "/api/v1/ai"
DATA = b"checkpoint 1\ncheckpoint 2\n"
BINDING = "a" * 64


class Probe:
    def __init__(self):
        self.calls = []

    def send(self, body, *, expected_sha256, expected_generation, keys, authorized, cancelled, timeout):
        check(authorized() and not cancelled() and expected_generation == 1, "authority")
        check(sha256(body).hexdigest() == expected_sha256, "wire")
        document = json.loads(body)
        check(document["model"] == MODEL, "model")
        self.calls.append(expected_sha256)
        if document["messages"][-1]["content"] == "Repeat the example JSON.":
            return FlashResult("provider_timeout", True, False)
        claims = []
        if '"source":"E1"' in document["messages"][-1]["content"]:
            claims = [{"text": "Checkpoint recorded", "supporting": ["E1"],
                       "contradicting": [], "uncertainty": "Missing final result"}]
        result = dict(outcome="answered", summary="Checkpoint status", claims=claims, gaps=["Outcome"])
        return FlashResult("completed", True, True, json.dumps(result), MODEL, 120, 80, 0,
                           estimate_microusd(120, 80))


@contextmanager
def client(profile, probe, adapter):
    settings, engine, principal, token = profile
    keys = SimpleNamespace(status=lambda: SimpleNamespace(state="ready", generation=1))
    runtime = ai_runtime.Runtime(keys, lambda binding: binding == BINDING, dispatch=probe.send, adapter=adapter)
    app = create_app(settings, runtime_engine=engine, expected_migration=db.GROUP2_MIGRATION,
                     group1_principal_id=principal, investigation_runtime=runtime)
    with TestClient(app, headers={"Authorization": "Bearer " + token, "X-OmniForge-Principal": str(principal),
                                  "X-OmniForge-Owner-Binding": BINDING}) as http:
        yield http
    check(engine.pool.checkedout() == 0 and not runtime.inflight, "app shutdown")


def post(http, path, body, key=None, expected=200):
    response = http.post(AI + path, json=body, headers={"Idempotency-Key": key} if key else {})
    return cases.ok(response, expected, path).json()


def run(http, plan, probe, terminal="completed"):
    before = len(probe.calls)
    preview = post(http, "/previews", plan)
    path = "/previews/" + preview["id"] + "/approve"
    key = str(uuid4())
    post(http, path, {"sha256": "0" * 64}, key, 409)
    check(len(probe.calls) == before, "changed approval withheld")
    approve = {"sha256": preview["sha256"]}
    op = post(http, path, approve, key)
    endpoint = AI + "/operations/" + op["id"]
    until = time.monotonic() + 15
    while time.monotonic() < until:
        state = cases.ok(http.get(endpoint), 200, "status").json()
        if state["status"] not in {"running", "queued", "leased"}:
            break
        time.sleep(.03)
    check(state["status"] == terminal, "terminal " + state["status"] + " " + str(state["reason"]))
    check(post(http, path, approve, key)["id"] == op["id"], "replay")
    check(probe.calls[before:] == [preview["sha256"]], "exactly one request")
    check(http.get(endpoint + "/events").json()["items"], "progress")
    return state


def reject_stale(http, plan, root, probe):
    params = {"case_id": plan["case_id"]}
    item = str(uuid4())
    memory = dict(params, text="Synthetic reminder", expires_days=1)
    post(http, "/memory", memory, item)
    active = post(http, "/previews", dict(plan, memory_ids=[item]))
    post(http, "/memory/" + item + "/remove", {})
    post(http, "/memory", memory, item, 409)
    post(http, "/previews/" + active["id"] + "/approve", {"sha256": active["sha256"]}, str(uuid4()), 409)
    check(not http.get(AI + "/memory", params=params).json()["items"], "removed memory")
    pending = post(http, "/previews", plan)
    # Change bytes outside the excerpt in our own fresh disposable fixture only.
    blob = root / "blobs" / sha256(DATA).hexdigest()
    check(blob.read_bytes() == DATA, "isolated original")
    try:
        blob.write_bytes(b"!" + DATA[1:])
        post(http, "/previews/" + pending["id"] + "/approve", {"sha256": pending["sha256"]}, str(uuid4()), 409)
    finally:
        blob.write_bytes(DATA)
    check(not probe.calls, "stale calls refused")


def journey(source, adapter):
    probe = Probe()
    migrate.upgrade(migrate.GROUP2, settings=source[0], engine=source[1])
    with client(source, probe, adapter) as http:
        cases.ok(http.get(AI + "/status", headers={"X-OmniForge-Owner-Binding": "0" * 64}), 403, "session")
        case = cases.ok(http.post(cases.CASES, json={"title": "Synthetic", "objective": "Checkpoint"},
                                  headers={"Idempotency-Key": "create"}), 201, "create").json()
        path = cases.CASES + "/" + case["id"]
        origin = cases.ok(http.post(path + "/artifacts", params={"expected_revision": 1},
                          files={"file": ("check.txt", DATA, "text/plain")},
                          headers={"Idempotency-Key": "one"}), 201, "upload").json()
        ref = dict(association_id=origin["id"], revision=origin["revision"], sha256=sha256(DATA).hexdigest(),
                   start=DATA.rindex(b"checkpoint"), end=len(DATA)-1)
        scope = dict(case_id=case["id"], case_revision=2)
        plan = dict(scope, role="investigator", question="Which checkpoint?", passages=[ref])
        reject_stale(http, plan, source[0].artifact_root, probe)
        key = str(uuid4())
        post(http, "/sets", dict(scope, title="Checkpoint", passages=[ref]), key)
        check(http.get(AI + "/sets", params={"case_id": case["id"]}).json()["items"][0]["passages"] == [ref],
              "named selection")
        post(http, "/sets/" + key + "/remove", {})
        first = run(http, plan, probe)
        check(first["passages"][0]["start"] == ref["start"], "second occurrence")
        post(http, "/operations/" + first["id"] + "/review", {"decision": "comment", "text": "Review"})
        verify = run(http, dict(scope, role="verifier", parent_id=first["id"], question=""), probe)
        report = run(http, dict(scope, role="reporter", parent_id=verify["id"], question=""), probe)
        cases.ok(http.get(AI + "/operations/" + report["id"] + "/report.md"), 200, "report")
        side = run(http, dict(scope, role="investigator", parent_id=first["id"], branch=True,
                              question="What is missing?"), probe)
        check(side["thread_id"] != first["thread_id"], "side thread")
        post(http, "/operations/" + side["id"] + "/promote", {})
        run(http, dict(role="chat", question="Standalone"), probe)
        uncertain = run(http, dict(role="diagnostic", question=""), probe, "uncertain")
    with client(source, probe, adapter) as http:
        summary = http.get(AI + "/status").json()
        check([row["id"] for row in summary["holds"]] == [uncertain["id"]], "durable diagnostic hold")
        post(http, "/operations/" + uncertain["id"] + "/reconcile", {"confirm": True})
        check(not http.get(AI + "/status").json()["holds"], "explicit reconcile")
        package = cases.ok(http.get(path + "/investigation-package", params={"expected_revision": 2}),
                           200, "investigation backup").content
        check(b"Standalone" not in package and b"Synthetic reminder" not in package, "package scope")
    check(len(probe.calls) == 6, "no automatic replay")
    return first, package


def restore(destination, adapter, first, package):
    migrate.upgrade(migrate.GROUP2, settings=destination[0], engine=destination[1])
    headers = {"Content-Type": "application/json"}
    probe = Probe()
    with client(destination, probe, adapter) as http:
        cases.ok(http.post(cases.RESTORE + "/preview", content=package, headers=headers), 200, "v2 preview")
        headers.update({"X-OmniForge-Package-SHA256": sha256(package).hexdigest(), "Idempotency-Key": "restore"})
        cases.ok(http.post(cases.RESTORE, content=package, headers=headers), 201, "restore")
        result = http.get(AI + "/threads/" + first["thread_id"]).json()
        check(result["restored"] and len(result["items"]) == 3 and result["promotions"], "inert thread")
        check(result["items"][0]["passages"] == first["passages"], "portable reference")
        check(http.get(AI + "/status").json()["spent_microusd"] == 0 and not probe.calls, "no imported charges")


def occupied(destination, package):
    """Refuse intervening AI data before publication, leaving the workspace usable."""
    migrate.upgrade(migrate.GROUP2, settings=destination[0], engine=destination[1])
    headers = {"Content-Type": "application/json"}
    probe = Probe()
    with client(destination, probe, "direct") as http:
        cases.ok(http.post(cases.RESTORE + "/preview", content=package, headers=headers), 200, "empty review")
        run(http, dict(role="chat", question="Standalone"), probe)
        cases.ok(http.post(cases.RESTORE + "/preview", content=package, headers=headers), 409, "occupied review")
        headers.update({"X-OmniForge-Package-SHA256": sha256(package).hexdigest(), "Idempotency-Key": "restore"})
        cases.ok(http.post(cases.RESTORE, content=package, headers=headers), 409, "occupied restore")
        cases.ok(http.post(cases.CASES, json={"title": "Still usable"},
                           headers={"Idempotency-Key": "new-case"}), 201, "no stuck reservation")


def main():
    ci = cases.ci
    root, settings, url, container = ci.ci_environment()
    cluster = ci.prove_same_cluster(settings, container)
    with cases.profile(root, url, container, cluster) as profile:
        migrate.upgrade(migrate.GROUP2, settings=profile[0], engine=profile[1])
        exercise(profile[1], disposable=True)
    for adapter in ("direct", "graphlib"):
        with cases.profile(root, url, container, cluster) as source:
            backup = journey(source, adapter)
        with cases.profile(root, url, container, cluster) as destination:
            restore(destination, adapter, *backup)
    with cases.profile(root, url, container, cluster) as destination:
        occupied(destination, backup[1])
    print("Group 2 isolated dispatch, consent, branches, restart and portable recovery passed")


if __name__ == "__main__":
    main()

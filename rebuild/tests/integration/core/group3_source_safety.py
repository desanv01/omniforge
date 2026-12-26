"""Mounted source consent and race checks with disposable cases and inert scripts."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Event
from unittest.mock import patch
from uuid import uuid4

from services.api.defense import connected, kev_refresh, source_connector, verification_routes
from services.api.defense.engine_inputs import encoded
from tests.contracts.detection import test_defense_intel as intel
from tests.contracts.detection import test_defense_source_connector as source
from tests.integration.core.group3_defense import CHECK, Witness, cases, client, create, post
from tests.integration.core.group3_research import get


def _preview(http, base, request, available):
    plan = post(http, base + "/sources/preview", request)
    state = plan["status"]
    expected = "simulation_only" if available else "unavailable"
    CHECK(plan["available"] is available and plan["disclosure"]["availability"] == expected
          and plan["disclosure"]["qualified"] is False and state["state"] == "awaiting_confirmation",
          "exact source disclosure")
    approve = {"expected_generation": state["generation"], "request": request,
               "approval": {"confirm": True, "digest": state["approval_digest"]}}
    return base + "/sources/" + state["id"], state, approve


def _control(http, op, state, step, code=200):
    return post(http, op + "/control", {"step": step, "expected_generation": state["generation"]},
                status=code)


def _refresh(http, witness):
    base, _ = create(http)
    path = base + "/sources/activity"
    saved = {"expected_case_revision": 2, "action": "kev_refresh"}
    check = {"expected_case_revision": 2, "action": "splunk_check"}
    body = encoded(intel.catalog(intel.advisory()))
    mirror = kev_refresh.ScriptedMirror(kev_refresh.Reply(200, body, len(body)))
    peer = source.scripted()
    runtime = connected.Runtime(binding=source.PROFILE, script=peer, mirror=mirror,
                                publish=verification_routes.publication.publish)
    deps = http.app.dependency_overrides
    deps[verification_routes.source_runtime] = lambda: runtime
    try:
        empty = get(http, path)
        CHECK(empty["availability"] == "unavailable" and not any(
            v is not None for k, v in empty.items() if k != "availability"), "empty source activity")
        for request in (check, saved):
            runtime = replace(runtime, mode="unavailable")
            op, state, approve = _preview(http, base, request, False)
            runtime = replace(runtime, mode="scripted")
            rejected = post(http, op + "/approve", approve, status=409)
            CHECK(rejected["code"] == "defense_stale" and get(http, op) == state
                  and not peer.calls and not mirror.requests, "inactive preview cannot become active")
            _control(http, op, state, "stop")
        op, state, approve = _preview(http, base, check, True)
        changed = replace(runtime, binding=source.PROFILE.model_copy(update={"revision": 2}))
        runtime, initial = changed, runtime
        post(http, op + "/approve", approve, status=409)
        CHECK(not peer.calls and state == get(http, op), "replacement source not approved")
        _control(http, op, state, "stop")

        runtime = initial
        op, state, approve = _preview(http, base, saved, True)
        waiting = get(http, path)
        CHECK(waiting["active_id"] == state["id"] and waiting["active_state"] == state["state"]
              and waiting["last_attempt_id"] is None, "preview holds slot without claim")
        done = post(http, op + "/approve", approve)
        CHECK(done["state"] == "committed" and len(mirror.requests) == 1, "first catalog committed")
        result = get(http, op + "/result")
        before = get(http, path)
        CHECK(before["last_attempt_id"] == before["last_success_id"] == done["id"]
              and before["last_entry_id"] == done["entry_id"] and before["active_id"] is None,
              "first committed activity")
        refused = b"private synthetic diagnostic"
        throttled = kev_refresh.ScriptedMirror(kev_refresh.Reply(429, refused, len(refused)))
        runtime = replace(runtime, mirror=throttled)
        again, _, confirm = _preview(http, base, {**saved, "expected_case_revision": 3}, True)
        failure = post(http, again + "/approve", confirm)
        after = get(http, path)
        CHECK(failure["state"] == after["active_state"] == after["last_attempt_state"] == "unknown"
              and after["active_id"] == after["last_attempt_id"] == failure["id"]
              and after["last_attempted_at"] and all(after[k] == before[k] for k in (
                  "last_success_id", "last_successful_at", "last_entry_id"))
              and refused not in encoded([failure, after]), "failed refresh preserves last success")
        CHECK(post(http, again + "/approve", confirm) == failure and len(throttled.requests) == 1
              and get(http, op + "/result") == result
              and get(http, base.removesuffix("/defense"))["revision"] == 3,
              "no duplicate publication or retry")
        _control(http, again, failure, "abandon")
        CHECK(get(http, path) == {**after, "active_id": None, "active_state": None},
              "explicit abandonment releases only the active slot")
        witness.live = False
        cases.ok(http.get(path), 401, "current authority required for activity")
    finally:
        witness.live = True
        deps.pop(verification_routes.source_runtime)


def _held(http, witness, *, revoke):
    base, _ = create(http)
    peer = source.scripted()
    runtime = connected.Runtime(mode="scripted", binding=source.PROFILE, script=peer,
                                publish=verification_routes.publication.publish)
    deps = http.app.dependency_overrides
    deps[verification_routes.source_runtime] = lambda: runtime
    entered, finish = Event(), Event()
    exchange = peer.exchange

    def delayed(*args):
        reply = exchange(*args)
        if args[1] == source_connector.EXPORT:
            entered.set()
            CHECK(finish.wait(15), "bounded held response")
        return reply

    try:
        request = {"action": "splunk_read", "expected_case_revision": 2,
                   "read": source.READ.model_dump(mode="json")}
        op, _, approve = _preview(http, base, request, True)
        key = str(uuid4())
        with patch.object(type(peer), "exchange", side_effect=delayed), ThreadPoolExecutor(max_workers=1) as pool:
            pending = pool.submit(post, http, op + "/approve", approve, key, 401 if revoke else 200)
            try:
                CHECK(entered.wait(15), "attempt waiting for its export response")
                current = post(http, op + "/approve", approve, key)
                CHECK(current["state"] == "running" and post(http, op + "/approve", approve) == current,
                      "same and different approval keys observe one attempt")
                _control(http, op, current, "recover", 409)
                if revoke:
                    witness.live = False
                else:
                    CHECK(_control(http, op, current, "stop")["state"] == "stopping", "held read stopped")
            finally:
                finish.set()
            returned = pending.result(timeout=20)
        witness.live = True
        state = get(http, op)
        if revoke:
            CHECK(state["state"] == "running", "revoked session cannot settle a claim")
            state = _control(http, op, state, "recover")
        else:
            CHECK(returned == state, "late response discarded")
        CHECK(state["state"] == "unknown" and not state["entry_id"] and not state["result_sha256"]
              and post(http, op + "/approve", approve, key) == state
              and peer.opens == peer.closes == 1 and len(peer.calls) == 3 and not peer.locked,
              "one retired attempt, no replay or publication")
        cases.ok(http.get(op + "/result"), 409, "no unpublished result")
        CHECK(get(http, base.removesuffix("/defense"))["revision"] == 2, "case evidence unchanged")
        _control(http, op, state, "abandon")
    finally:
        witness.live = True
        deps.pop(verification_routes.source_runtime)


def journey(profile):
    witness = Witness()
    with client(profile, witness) as http:
        _refresh(http, witness)
        _held(http, witness, revoke=False)
        _held(http, witness, revoke=True)

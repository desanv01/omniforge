"""Mounted synthetic source, consent, cross-check and report journeys.

No real credentials, HTTP connector or optional native tool is used by CI.
The optional native argument is restricted to the isolated Windows rehearsal.
"""
from hashlib import sha256
import json
from unittest.mock import patch
from uuid import uuid4

from sqlalchemy import text

from services.api.defense import connected, kev_refresh, tool_host, verification_routes
from services.api.defense.engine_inputs import encoded
from tests.contracts.detection import test_defense_sigma_preview as sigma
from tests.contracts.detection import test_defense_intel as intel
from tests.contracts.detection import test_defense_source_connector as source
from tests.contracts.detection import test_defense_source_evidence as samples
from tests.integration.core.group3_defense import CHECK, cases, client, create, post
from tests.integration.core.group3_research import attach, get, origin


def checks(http, *, native):
    case, request = create(http)
    xml, sample = create(http, sigma.XML)
    aggregate = {"expected_case_revision": 2, "profile": {"kind": "profile", "origin": origin(request),
                 "options": {}}, "query": {"group_by": "approved", "limit": 2}}
    numeric = {"expected_case_revision": 2, "origin": origin(sample), "ingested_at": sigma.TIME,
               "rule_source": sigma.examples.NumericTests().rule(EventID=1).decode(),
               "owner_supplied_rule": True}
    expected = sigma.analysis.numeric_preview(sigma.XML, numeric["rule_source"].encode(),
                                               ingested_at=sigma.TIME)["result_sha256"]
    for engine, base, op, preview in (("aggregate", case, "preview", aggregate),
                                      ("sigma", xml, "numeric", numeric)):
        path = base + "/analyses/"
        check = path + "check-" + engine
        key = "local-check"
        with patch.object(tool_host.Host, "run", side_effect=AssertionError("unexpected launch")):
            # The correct recomputed numeric digest is insufficient until
            # the matching preview operation is durable in this case.
            supplied = expected if engine == "sigma" else "0" * 64
            post(http, check, {"preview": preview, "result_sha256": supplied}, key, status=409)
        result = post(http, path + op, preview)
        digest = (result["receipt"] if engine == "aggregate" else result)["result_sha256"]
        body = {"preview": preview, "result_sha256": digest}
        if native:
            receipt = post(http, check, body, key)
            CHECK(receipt["state"] == "verified" and receipt["verification"] and receipt["settled"],
                  engine + " native " + str(receipt.get("reason")))
        else:
            with patch.object(tool_host.Host, "run", side_effect=tool_host.ToolError("tool_unavailable")) as child:
                receipt = post(http, check, body, key)
                CHECK(receipt["state"] == "unavailable" and receipt["verification"] is None
                      and receipt["settled"] and child.call_count == 1, "unavailable tool")
        with patch.object(tool_host.Host, "run", side_effect=AssertionError("duplicate tool")):
            CHECK(post(http, check, body, key) == receipt, "no second dispatch")
            post(http, check, {**body, "result_sha256": "1" * 64}, key, 409)


def windows(http):
    original = samples.envelope(samples.row())
    base, item = create(http, original)
    selection = samples.supplied(original).model_dump(mode="json")
    selection["origin"] = origin(item)
    request = {"expected_case_revision": 2, "selection": selection, "project_audit": True}
    path = base + "/windows"
    first = post(http, path, request, "first")
    CHECK(first["case_revision"] == 3 and first["projection"]["association_revision"] == 1
          and len(first["links"]) == 1 and post(http, path, request, "first") == first, "single projection")
    locator = first["links"][0]["source"]
    CHECK(sha256(original[locator["start"]:locator["end"]]).hexdigest() == locator["sha256"],
          "projection to exact source")
    CHECK(get(http, path + "/" + first["id"]) == first, "verified projection readback")
    post(http, path, {**request, "project_audit": False}, "first", 409)
    profile = {"kind": "profile", "origin": first["projection"], "options": {"format": "jsonl"}}
    summary = post(http, base + "/analyses/preview", {"profile": profile, "expected_case_revision": 3})
    CHECK(summary["accepted"] == 1, "projected evidence in lab")

    later_origin = attach(http, base, 3, samples.envelope())
    later = {**selection, "origin": later_origin, "start": selection["end"], "end": "2024-05-01T10:00:00Z",
             "observed_at": "2024-05-01T11:00:00Z"}
    second = post(http, path, {"expected_case_revision": 4, "selection": later})
    pair = {"first_id": first["id"], "later_id": second["id"]}
    CHECK(post(http, path + "/compare", pair)["policy_effect"] == "not_established", "observational only")
    post(http, path + "/compare", {**pair, "later_id": first["id"]}, status=422)
    post(http, path, {"selection": {**later, "channel": "alert"}, "project_audit": True,
                      "expected_case_revision": 4}, status=422)
    CHECK(len(get(http, path)["windows"]) == 2, "no rejected window publication")
    return base, pair


def workflow(http, base, request):
    path = base + "/sources/"
    plan = post(http, path + "preview", request)
    state = plan["status"]
    CHECK(plan["available"] and state["state"] == "awaiting_confirmation", "single approval")
    op = path + state["id"]
    approve = {"expected_generation": state["generation"], "request": request,
               "approval": {"confirm": True, "digest": state["approval_digest"]}}
    post(http, op + "/approve", {**approve, "approval": {"confirm": True, "digest": "0" * 64}}, status=409)
    key = str(uuid4())
    result = post(http, op + "/approve", approve, key)
    CHECK(result["state"] == "committed" and post(http, op + "/approve", approve, key) == result
          and get(http, op) == result, "read and replay")
    return get(http, op + "/result")


def connected_sources(http):
    base, _ = create(http)
    start = {"expected_case_revision": 2, "action": "splunk_read", "read": source.READ.model_dump(mode="json")}
    preview = base + "/sources/preview"
    saved = {"expected_case_revision": 2, "action": "kev_refresh"}
    CHECK(post(http, preview, start, status=409)["code"] == "source_unconfigured", "installed source off")
    unavailable = post(http, preview, saved)
    CHECK(not unavailable["available"], "no automatic public feed")
    wait = unavailable["status"]
    post(http, base + "/sources/" + wait["id"] + "/control",
         {"expected_generation": wait["generation"], "step": "stop"})
    peer, keys = source.Adapter(), source.FixtureKeys()
    peer.bodies[-1] = encoded(dict(preview=False, lastrow=True, result=dict(
        event_id="fictional", _time="2025-01-01T09:30:00.000000+0000", _raw="invented"))) + b"\n"
    body = encoded(intel.catalog(intel.advisory()))
    mirror = kev_refresh.ScriptedMirror(kev_refresh.Reply(200, body, len(body)))
    with patch("adapters.secrets.flash._present", return_value=True):
        keys.change("enroll", hidden_input=lambda: source.SecretValue(source.TOKEN))
        runtime = connected.Runtime(binding=lambda: source.PROFILE, transport=peer, keys=keys,
                                    mirror=mirror, publish=verification_routes.publication.publish)
        deps = http.app.dependency_overrides
        deps[verification_routes.source_runtime] = lambda: runtime
        try:
            captured = workflow(http, base, start)
            CHECK(len(captured["splunk"]["evidence"]["events"]) == 1
                  and source.TOKEN not in encoded(captured) and len(peer.calls) == 3
                  and peer.opens == peer.closes and not keys._ports.locked, "synthetic read custody")
            receipt = workflow(http, base, {**saved, "expected_case_revision": 3})
            CHECK(receipt["snapshot"] is not None and len(mirror.requests) == 1, "one scripted refresh")
        finally:
            deps.pop(verification_routes.source_runtime)
    return base


def reports(http):
    base, req = create(http)
    marker = "Private review words"
    value = post(http, base + "/comparisons", req)
    post(http, base + "/comparisons/" + value["id"] + "/decisions",
         {"expected_revision": 1, "decision": "keep_baseline", "reason": marker})
    path = base + "/case-report"
    for format in ("markdown", "json"):
        for private in (False, True):
            choice = {"format": format, "include_owner_text": private, "expected_case_revision": 2}
            result = post(http, path, choice)
            raw = result["content"].encode()
            CHECK((marker.encode() in raw) == private and sha256(raw).hexdigest() == result["sha256"]
                  and result["case_revision"] == 2 and result == post(http, path, choice), "case report")
            if format == "json":
                CHECK(json.loads(raw)["case_id"] == base.split("/")[-2], "report binding")
    post(http, path, {**choice, "expected_case_revision": 3}, status=409)
    return path, choice


def journey(profile, *, native=False):
    _, engine, owner, _ = profile
    with client(profile) as http:
        checks(http, native=native)
        base, pair = windows(http)
        online = connected_sources(http)
        report, choice = reports(http)
    with client(profile) as http:
        for case in (base, report):
            auth = {"case": case.split("/")[4], "owner": owner}
            with engine.begin() as conn:
                conn.execute(text("UPDATE case_grants SET can_write=false WHERE case_id=:case AND principal_id=:owner"),
                             auth)
            if case == base:
                post(http, case + "/windows/compare", pair)
                post(http, case + "/windows", {}, status=403)
            else:
                post(http, report, choice)
            with engine.begin() as conn:
                conn.execute(text("DELETE FROM case_grants WHERE case_id=:case AND principal_id=:owner"), auth)
            if case == base:
                cases.ok(http.get(case + "/windows"), 403, "revoked windows")
            else:
                post(http, report, choice, status=403)
    return online

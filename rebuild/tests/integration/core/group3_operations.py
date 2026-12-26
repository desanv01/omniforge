"""Database-backed local replay, interrupted acknowledgement and a concurrent stop."""
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import patch

from services.api.defense import engine
from tests.integration.core.group3_defense import CHECK, Witness, cases, client, create, post
from tests.integration.core.group3_research import get


def advance(http, base, state, action, key=None, code=200):
    return post(http, base + "/" + state["id"] + "/steps",
                {"step": action, "expected_generation": state["generation"]}, key, code)


def journey(profile, indexed=None, target=None):
    witness = Witness()
    with client(profile, witness) as http:
        if indexed is None:
            indexed, request = create(http)
            target = post(http, indexed + "/comparisons", request)["id"]
        saved = get(http, indexed + "/comparisons/" + target)
        base = indexed + "/operations"
        draft = {"comparison_id": target, "expected_case_revision": 2, "expected_revision": saved["revision"]}
        start = post(http, base, draft, "queue")
        CHECK(start == post(http, base, draft, "queue"), "single start")
        post(http, base, draft, "different-key", 409)
        reserved = advance(http, base, start, "reserve")
        paused = advance(http, base, reserved, "pause")
        CHECK(paused["state"] == "paused", "pause")
        advance(http, base, reserved, "execute", code=409)

    with client(profile, witness) as http:
        path = base + "/" + start["id"]
        CHECK(get(http, path)["status"] == paused, "restart retained pause")
        other = post(http, indexed + "/comparisons/" + target + "/rerun",
                     {"expected_revision": saved["revision"]})
        for _ in range(50):
            later = post(http, base, {**draft, "comparison_id": other["id"],
                                      "expected_revision": other["revision"]})
            advance(http, base, later, "stop")
        first = get(http, base)
        CHECK(len(first) == 50 and first[0] == paused, "paused job remains reachable")
        CHECK(first == get(http, indexed + "/operation-pages/1"), "first page consistent")
        tail = get(http, indexed + "/operation-pages/2")
        CHECK(len(tail) == 1 and len({row["id"] for row in first + tail}) == 51, "stable paging")
        CHECK(get(http, indexed + "/operation-pages/3") == [], "no blank duplicates")
        CHECK(http.get(indexed + "/operation-pages/83").status_code == 422, "page cap")
        ready = advance(http, base, paused, "resume")
        CHECK(ready["attempt_id"] != start["attempt_id"], "new attempt")
        done = advance(http, base, ready, "execute", "first-execute")
        CHECK(done["state"] == "committed", "commit")
        with patch.object(engine, "compare", side_effect=AssertionError("duplicate scoring")):
            CHECK(done == advance(http, base, ready, "execute", "first-execute"), "lost ack")
            result = get(http, path + "/result")
            CHECK(result["result"] == saved["result"] and result["digest"] == saved["digest"]
                  and result["id"] != target and result["rerun_of"] == target, "reconciliation")
        expected = ["previewed", "reserved", "paused", "reserved", "running", "staged", "committed"]
        events = get(http, path)["events"]
        CHECK([e["phase"] for e in events] == expected and [e["sequence"] for e in events] == list(range(1, 8)),
              "ordered events")
        entered, finish = Event(), Event()
        evaluate = engine.compare
        calls = []

        def delayed(*args, **kwargs):
            CHECK(profile[1].pool.checkedout() == 0, "released grants during CPU")
            calls.append(True)
            entered.set()
            CHECK(finish.wait(20), "controlled evaluation")
            return evaluate(*args, **kwargs)

        held = advance(http, base, post(http, base, draft), "reserve")
        held_path = base + "/" + held["id"]
        with ThreadPoolExecutor(max_workers=1) as pool, patch.object(engine, "compare", side_effect=delayed):
            executing = pool.submit(advance, http, base, held, "execute", "race")
            try:
                CHECK(entered.wait(20), "entered evaluator")
                active = advance(http, base, held, "execute", "race")
                CHECK(active["state"] == "running", "duplicate while running")
                advance(http, base, active, "recover", code=409)
                stopped = advance(http, base, active, "stop")
                CHECK(stopped["state"] == "stopping", "stop requested")
            finally:
                finish.set()
            CHECK(executing.result(timeout=25)["state"] == "canceled" and len(calls) == 1, "late result discarded")
        cases.ok(http.get(held_path + "/result"), 409, "no result after stop")
        # Lose the current owner after the CPU work and before publication.
        pending = advance(http, base, post(http, base, draft), "reserve")
        def interrupt(*args, **kwargs):
            output = evaluate(*args, **kwargs)
            witness.live = False
            return output

        with patch.object(engine, "compare", side_effect=interrupt):
            advance(http, base, pending, "execute", "lost-auth", 401)
        witness.live = True

    with client(profile) as http:
        observed = get(http, base + "/" + pending["id"])["status"]
        CHECK(observed["state"] == "running" and not observed["entry_id"], "no publication after revocation")
        reset = advance(http, base, observed, "recover")
        CHECK(reset["state"] == "paused", "recover interrupted attempt")
        advance(http, base, reset, "stop")
        jobs = get(http, base) + get(http, indexed + "/operation-pages/2")
        CHECK(len(jobs) == 53 and sum(job["state"] == "canceled" for job in jobs) == 52
              and [job["id"] for job in jobs if job["state"] == "committed"] == [done["id"]],
              "one committed replay across pages")
    return len(events)

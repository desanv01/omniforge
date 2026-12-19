"""Run against a caller-owned, newly migrated, disposable PostgreSQL profile only.

No discovery, server start, service calls or credential operations. All operations
use invented principals, bodies and a fresh case. The caller owns DB disposal.
"""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from threading import Barrier
from uuid import uuid4

from sqlalchemy import text

from services.api.db import GROUP2_MIGRATION, migration_at
from services.api.runs.ai_journal import Journal, JournalError, recover


def check(test, label):
    if not test:
        raise AssertionError("AI journal fixture: " + label)


def refuses(code, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except JournalError as exc:
        check(exc.code == code, code + " refusal saw " + exc.code)
        return
    raise AssertionError("Expected refusal " + code)


def exercise(engine, *, disposable=False):
    check(disposable is True, "explicit disposable fixture")
    user, case, foreign = uuid4(), uuid4(), uuid4()
    session = sha256(uuid4().bytes).hexdigest()
    with engine.begin() as c:
        check(migration_at(c) == GROUP2_MIGRATION, "schema")
        check(not c.execute(text("SELECT EXISTS (SELECT 1 FROM ai_previews)")).scalar_one(), "empty journal")
        for uid in (user, foreign):
            c.execute(text("INSERT INTO principals(id,label,token_hash) VALUES(:id,'AI fixture',:token)"),
                      {"id": uid, "token": sha256(uuid4().bytes).hexdigest()})
        c.execute(text("""INSERT INTO cases(id,revision,title,objective,policy_profile_ref)
            VALUES(:id,1,'AI fixture','Demo','synthetic')"""), {"id": case})
        c.execute(text("INSERT INTO case_grants VALUES(:user,:case,true)"), {"user": user, "case": case})

    access = [True]
    j = Journal(engine, user, session, lambda c: access[0])
    other = Journal(engine, foreign, session, lambda c: True)
    replaced = Journal(engine, user, "1" * 64, lambda c: True)
    body = b'{"synthetic":true}'
    usage = dict(input_tokens=12, output_tokens=7, cached_tokens=0)
    answer = dict(outcome="insufficient_data", summary="Only a synthetic observation.",
                  claims=[], gaps=["More evidence needed."])

    def prepare(role="investigator", *, parent=None, branch=False, reserve=250, tokens=100):
        scope = {"chat": "standalone", "diagnostic": "diagnostic"}.get(role, "case")
        return j.preview(scope=scope, case_id=case if scope == "case" else None, role=role,
                         parent_id=parent, branch=branch, question="Synthetic question?", body=body,
                         pins=dict(estimated_input=tokens, max_tokens=50, generation=1,
                                   case_revision=1 if scope == "case" else None, passages=[]),
                         reserve_micros=reserve)

    def queue(*args, **kwargs):
        p = prepare(*args, **kwargs)
        return j.approve(p["id"], str(uuid4()), p["body_sha256"])["id"]

    def start(*args, **kwargs):
        ident = queue(*args, **kwargs)
        lease = j.claim(ident)
        return j.dispatch(ident, lease["fence"])

    def complete(op, charge=90):
        return j.finish(op["id"], op["fence"], usage=usage, cost_micros=charge, result=answer)

    p = prepare()
    refuses("not_found", replaced.get_preview, p["id"])
    refuses("conflict", j.approve, p["id"], "same", "0" * 64)
    ident = j.approve(p["id"], "same", p["body_sha256"])["id"]
    check(j.approve(p["id"], "same", p["body_sha256"])["id"] == ident, "approval replay")
    refuses("conflict", j.approve, p["id"], "another", p["body_sha256"])
    refuses("not_found", other.get, ident)
    refuses("not_found", replaced.claim, ident)

    def race(method, *args):
        barrier = Barrier(2)

        def contender():
            barrier.wait(timeout=10)
            try:
                return method(*args)
            except JournalError as exc:
                check(exc.code in ("conflict", "stale"), "duplicate transition")
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            winners = list(filter(None, pool.map(lambda _: contender(), range(2))))
        check(len(winners) == 1, "single winner")
        return winners[0]

    lease = race(j.claim, ident)
    check(j.renew(ident, lease["fence"]), "renewal")
    refuses("stale", j.dispatch, ident, lease["fence"] + 1)
    op = race(j.dispatch, ident, lease["fence"])
    check(op["body"] == body and j.budget()["reserved_micros"] == 250, "committed reservation")
    refuses("stale", j.get_preview, p["id"])
    pending = queue("chat")
    busy = j.claim(pending)
    refuses("busy", j.dispatch, pending, busy["fence"])
    check(j.cancel(pending, pause=True)["status"] == "paused", "pause before send")
    check(complete(op)["result"] == answer and complete(op, 110)["cost_micros"] == 90, "idempotent settlement")
    check(j.approve(p["id"], "same", p["body_sha256"])["id"] == ident, "terminal approval replay")
    check(j.budget() == dict(spent_micros=90, reserved_micros=0), "spend once")
    check([e["type"] for e in j.events(ident, after=1)] == ["leased", "running", "completed"], "ordered events")
    j.review(ident, "comment", "Synthetic review")
    side = complete(start(parent=ident, branch=True))
    check(side["thread_id"] != op["thread_id"], "branch isolation")
    check(len(j.promote(side["id"])["promotions"]) == 1, "promotion")
    check(len(j.promote(side["id"])["promotions"]) == 1, "promotion replay")
    follow = complete(start("verifier", parent=ident))
    check(follow["thread_id"] == op["thread_id"] and follow["investigation_id"] == ident, "follow-up")
    j.update_thread(side["thread_id"], title="Side", archived=True)
    refuses("stale", prepare, parent=side["id"])
    history = j.export_history(case)
    check(len(history["threads"]) == 2, "portable history")
    refuses("dependent_branch", j.update_thread, op["thread_id"], delete=True)
    j.update_thread(side["thread_id"], delete=True)
    refuses("not_found", j.get, side["id"])
    check(not j.thread(op["thread_id"])["promotions"], "promotion retirement")
    late = start("chat")
    j.cancel(late["id"])
    check(not j.renew(late["id"], late["fence"]), "cancellation fence")
    check(complete(late)["result"] is None and j.get(late["id"])["cost_micros"] == 90, "late cost only")
    interrupted = start("diagnostic")
    with engine.begin() as c:
        c.execute(text("""UPDATE ai_operations SET lease_until=clock_timestamp()-interval '1 second',
            dispatched_at=clock_timestamp()-interval '1 day' WHERE id=:id"""), {"id": interrupted["id"]})
    check(recover(engine) == 1 and recover(engine) == 0, "recovery idempotent")
    check(j.budget()["reserved_micros"] == 250 and j.get(interrupted["id"])["status"] == "uncertain",
          "unresolved prior-day hold")
    refuses("conflict", j.claim, interrupted["id"])
    check(j.reconcile(interrupted["id"])["cost_micros"] == 250, "conservative reconciliation")
    check(j.budget()["reserved_micros"] == 0, "released hold")
    lost = start()
    access[0] = False
    refuses("forbidden", complete, lost)
    access[0] = True
    check(j.get(lost["id"])["cost_micros"] == 90 and not j.get(lost["id"])["result"], "revoked accounting")
    prior = complete(start())
    verifier = start("verifier", parent=prior["id"])
    over = j.finish(verifier["id"], verifier["fence"], usage=dict(usage, input_tokens=48001),
                    cost_micros=90, result=answer)
    check(over["status"] == "failed" and over["reason"] == "overrun", "measured excess")
    blocked = j.claim(queue("reporter", parent=prior["id"]))
    refuses("budget", j.dispatch, blocked["id"], blocked["fence"])
    j.cancel(blocked["id"])
    stale = j.claim(queue())
    with engine.begin() as c:
        c.execute(text("UPDATE cases SET revision=2 WHERE id=:id"), {"id": case})
    refuses("stale", j.dispatch, stale["id"], stale["fence"])
    j.cancel(stale["id"])
    # Keep fixture evidence until caller retires this disposable database.
    return {"race_winners": 1, "history_threads": 2, "recovery": "reconciled", "revoked": "cost_only"}

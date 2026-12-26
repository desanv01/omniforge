"""Exercise saved local work through PostgreSQL, real ASGI and the case access boundary."""
import json
from uuid import uuid4
from unittest.mock import patch

from sqlalchemy import text

from tests.integration.core.group3_defense import CHECK, cases, client, create, post


def origin(item):
    return {n: item[n] for n in ("association_id", "association_revision", "sha256")}


def pin(item):
    return {n: item[n] for n in ("id", "revision", "digest")}


def attach(http, base, revision, data):
    path = base.removesuffix("/defense") + "/artifacts"
    upload = http.post(path, params={"expected_revision": revision},
                       files={"file": ("local.json", data, "application/json")},
                       headers={"Idempotency-Key": str(uuid4())})
    saved = cases.ok(upload, 201, "upload").json()
    return {"association_id": saved["id"], "association_revision": saved["revision"], "sha256": saved["sha256"]}


def get(http, path):
    return cases.ok(http.get(path), 200, path.split("/")[-1]).json()


def library(http):
    base, request = create(http)
    index = base + "/library"
    def save(title, spec):
        return post(http, index, {"title": title, "reason": "Study the local export.",
                                  "spec": spec, "expected_case_revision": 2})

    profile = {"kind": "profile", "origin": origin(request), "options": {}}
    src = save("Service records", profile)
    query = {"filters": [request["baseline"]["any"][0]["all"][0]], "group_by": "approved", "limit": 2}
    preview = post(http, base + "/analyses/preview", {"profile": profile, "expected_case_revision": 2,
                                                    "query": query})
    CHECK((preview["accepted"], preview["filtered"], preview["returned"]) == (8, 5, 2)
          and preview["capped"] and "label" not in preview["rows"][0], "filter coverage")
    saved = save("Starts", {"kind": "filter", "profile": pin(src), "query": query})
    replay = post(http, index + "/" + saved["id"] + "/replay", {"expected_revision": 1})
    CHECK(preview == replay["preview"], "saved filter")

    dataset = save("Service evaluation", {"kind": "dataset", "profile": pin(src)})
    before = post(http, base + "/comparisons", request)
    baseline = save("Old", {"kind": "rule", "profile": pin(src), "rule": request["baseline"]})
    candidate = save("Proposed", {"kind": "rule", "profile": pin(src), "rule": request["candidate"]})
    bound = {**request, "library": {"baseline": pin(baseline), "candidate": pin(candidate), "dataset": pin(dataset)}}
    frozen = post(http, base + "/comparisons", bound)
    CHECK(frozen["result"] == before["result"] and frozen["digest"] != before["digest"], "binding")
    loc = next(r for r in frozen["result"]["rows"] if r["event_id"] == "P3")
    correction = {"event_id": "P3", "sha256": loc["sha256"], "label": "benign", "origin": "owner",
                  "reason": "Correct the independently checked example."}
    revised = {"expected_revision": 1, "reason": "Reviewed a real label disagreement in the sample.",
               "title": "Service evaluation", "spec": {**dataset["spec"], "corrections": [correction]}}
    item = index + "/" + dataset["id"]
    updated = post(http, item + "/revisions", revised)
    CHECK(updated["prior_exposure"] and updated["parent"] == pin(dataset), "known prior review")
    post(http, item + "/revisions", revised, status=409)
    post(http, base + "/comparisons", bound, status=409)
    bound["library"]["dataset"] = pin(updated)
    changed = post(http, base + "/comparisons", bound)
    result, original = changed["result"], frozen["result"]
    CHECK([result["baseline"][key] for key in ("tp", "fp", "tn", "fn")] == [2, 3, 2, 1]
          and [result["candidate"][key] for key in ("tp", "fp", "tn", "fn")] == [2, 1, 4, 1]
          and result["label_revision_sha256"] == updated["snapshot"]["label_revision_sha256"]
          and result["result_sha256"] != original["result_sha256"], "corrected denominators and seals")
    CHECK(get(http, item + "/versions/1")["historical"], "historical revision")
    restored = post(http, item + "/restore", {"expected_revision": 2, "source": pin(dataset),
                                             "reason": "Revert using a new revision."})
    CHECK(restored["revision"] == 3 and restored["snapshot"] == dataset["snapshot"], "revert")
    rerun = post(http, base + "/comparisons/" + changed["id"] + "/rerun", {"expected_revision": 1})
    CHECK(rerun["result"] == result and rerun["digest"] == changed["digest"], "original frozen labels")
    CHECK(len(get(http, index)["items"]) == 7, "all versions")
    with patch("services.api.defense.engine.compare", side_effect=AssertionError("unexpected scoring")):
        CHECK(get(http, base + "/comparisons/" + frozen["id"]) == frozen, "immutable earlier decision")
    return base, changed["id"]


def suggestions(http, *, opening_original=False):
    base, request = create(http)
    data = b"\n".join(json.dumps({"event_id": "T" + str(i), "label": kind, "fields": {
        "action": "idle", "status": value}}).encode() for i, (kind, value) in enumerate(
            [("attack", "busy"), ("attack", "busy"), ("benign", "expected")]))
    tuning = attach(http, base, 2, data)
    def save(spec):
        return post(http, base + "/library", {"title": "Separate study", "spec": spec,
                                              "expected_case_revision": 3, "reason": "Separate cohorts"})
    src = pin(save({"kind": "profile", "origin": origin(request)}))
    dataset = pin(save({"kind": "dataset", "profile": src, "tuning": tuning}))
    left = pin(save({"kind": "rule", "profile": src, "rule": request["baseline"]}))
    body = {"dataset": dataset, "baseline": left, "fields": ["status"], "expected_case_revision": 3}
    suggestion = post(http, base + "/analyses/suggest", body)
    CHECK(suggestion["status"] == "proposed" and suggestion["supports"] == [2], "tuning only")
    if opening_original:
        path = base + "/library/" + dataset["id"]
        CHECK(not get(http, path)["evaluation_reviewed"], "evaluation still unviewed")
        read = "/api/v1/artifacts/" + request["association_id"] + "/ranges"
        cases.ok(http.get(read, params={"start_byte": 0, "end_byte": 12}), 200, "open original")
        current = get(http, path)
        CHECK(current["evaluation_reviewed"] and not current["prior_exposure"]
              and pin(current) == dataset, "durable disclosure, immutable version")
        CHECK(post(http, base + "/analyses/suggest", body, status=409)["code"] == "fresh_evaluation_required",
              "no tuning after opening original without correction")
        return
    saved = save({"kind": "filter", "profile": src,
                  "query": {"filters": [request["baseline"]["any"][0]["all"][0]], "group_by": "action"}})
    CHECK(not saved["prior_exposure"] and saved["snapshot"]["filtered"] == 5, "first filter disclosure")
    CHECK(post(http, base + "/analyses/suggest", body, status=409)["code"] == "fresh_evaluation_required",
          "no tuning after saved filter counts, even before replay")
    post(http, base + "/library/" + saved["id"] + "/replay", {"expected_revision": 1})
    CHECK(save({"kind": "dataset", "profile": src, "tuning": tuning})["prior_exposure"], "filter reviewed")
    refused = post(http, base + "/analyses/suggest", body, status=409)
    CHECK(refused["code"] == "fresh_evaluation_required", "no tuning after filter disclosure")


NOTICE = {"title": "Training", "catalogVersion": "2026.12.25.1", "dateReleased": "2026-12-25T00:00:00Z",
          "count": 1, "vulnerabilities": [{
             "cveID": "CVE-2099-1001", "vendorProject": "Example", "product": "Desk",
             "vulnerabilityName": "Training notice", "dateAdded": "2026-12-24",
             "shortDescription": "Check local records.", "requiredAction": "Review inventory.",
             "dueDate": "2027-01-10", "knownRansomwareCampaignUse": "Unknown",
             "notes": "https://example.invalid/record", "cwes": ["CWE-20"]}]}
INVENTORY = {"schema_version": 1, "revision": 1, "captured_at": "2026-12-25T00:00:00Z",
             "assertions": [{"asset_id": "host-1", "vendor": "Example", "product": "Desk",
                             "version": "1.4", "basis": "observed",
                             "observed_at": "2026-12-24T12:00:00Z", "source": "Lab file"}]}


def notices(http):
    raw = json.dumps(NOTICE).encode()
    base, record = create(http, raw)
    inv = attach(http, base, 2, json.dumps(INVENTORY).encode())
    inbox = base + "/advisories/"
    for kind, source in (("kev", origin(record)), ("inventory", inv)):
        result = post(http, inbox + "import", {"kind": kind, "origin": source, "expected_case_revision": 3,
                                              "previous_id": None})
        CHECK(not result["duplicate"], "new snapshot")
    current = post(http, inbox + "list", {})
    CHECK(current["total"] == 1 and current["items"][0]["state"] == "new", "inbox")
    key = current["items"][0]["id"]
    notice = post(http, inbox + "item", {"id": key})
    CHECK(notice["hints"][0]["applicability"] == "unknown" and not notice["decisions"], "unproven hint")
    decision = {"id": key, "snapshot_id": current["kev"]["id"], "item_digest": notice["item"]["digest"],
                "expected_case_revision": 3, "previous_id": None, "inventory_id": current["inventory"]["id"],
                "asset_id": "host-1", "link_case": True, "priority": "high", "state": "needs_evidence",
                "reason": "Version coverage is missing."}
    result = post(http, inbox + "review", decision, "review")
    CHECK(post(http, inbox + "review", decision, "review") == result, "single review")
    post(http, inbox + "review", decision, status=409)
    start = raw.index(key.encode())
    citation = {**origin(record), "start": start, "end": start + len(key)}
    stages = [{"id": "check", "question": "Is the version known?", "alternative": "Stale file"},
              {"id": "confirm", "question": "Does the source agree?", "alternative": "Unknown edition",
               "depends_on": ["check"]}]
    study = post(http, base + "/scenarios", {"expected_case_revision": 3, "title": "Version evidence",
                 "question": "What evidence is missing?", "basis": "advisory", "basis_citation": citation,
                 "stages": stages})
    CHECK(study["stages"][1]["state"] == "blocked", "dependent stage")
    path = base + "/scenarios/" + study["id"]
    first = {"expected_revision": 1, "stage_id": "check", "conclusion": "observed", "reason": "Two local files.",
             "evidence": [{**citation, "role": "supporting"},
                          {**inv, "start": 0, "end": 18, "role": "contradictory"}]}
    review = post(http, path + "/reviews", first)
    CHECK(len(review["timeline"]) == 2 and review["stages"][1]["state"] == "pending", "counter-evidence")
    post(http, path + "/reviews", first, status=409)
    last = post(http, path + "/reviews", {"expected_revision": 2, "stage_id": "confirm",
                "conclusion": "failed", "reason": "No comparable export.", "gaps": ["Missing confirmation"]})
    CHECK(last["failure_count"] == 1 and get(http, base + "/scenarios")["scenarios"][0]["revision"] == 3,
          "failed stage retained")
    return base, path, last


def journey(profile):
    _, engine, user, _ = profile
    with client(profile) as http:
        indexed, comparison = library(http)
        suggestions(http)
        suggestions(http, opening_original=True)
        base, path, last = notices(http)
    with client(profile) as http:
        CHECK(get(http, path) == last, "scenario reopen")
        CHECK(len(post(http, base + "/advisories/item", {"id": "CVE-2099-1001"})["decisions"]) == 1, "inbox reopen")
        auth = {"case": last["case_id"], "owner": user}
        with engine.begin() as conn:
            conn.execute(text("UPDATE case_grants SET can_write=false WHERE case_id=:case AND principal_id=:owner"),
                         auth)
        CHECK(post(http, base + "/advisories/list", {})["total"] == 1, "read-only inbox")
        post(http, base + "/advisories/review", {}, status=403)
        post(http, base + "/scenarios", {}, status=403)
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM case_grants WHERE case_id=:case AND principal_id=:owner"), auth)
        cases.ok(http.get(path), 403, "expired scenario")
        post(http, base + "/advisories/list", {}, status=403)
    return indexed, comparison

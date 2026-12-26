"""Mounted advisory investigation, historical reports and empty-profile v3 replay."""
from hashlib import sha256
import json

from tests.integration.core import group3_recovery as packages
from tests.integration.core.group3_defense import CHECK, client, create, post
from tests.integration.core.group3_research import INVENTORY, NOTICE, attach, get, origin


REVISION = 4  # One case, three committed synthetic originals.
ITEM = NOTICE["vulnerabilities"][0]


def _reports(http, base, saved, decisions):
    pin = saved["advisory"]
    first, latest = decisions
    content = {}
    for kind in ("json", "markdown"):
        result = post(http, base + "/case-report",
                      {"format": kind, "include_owner_text": False, "expected_case_revision": REVISION})
        raw = content[kind] = result["content"]
        CHECK(result["case_revision"] == REVISION and sha256(raw.encode()).hexdigest() == result["sha256"]
              and all(value not in raw for value in (first["reason"], latest["reason"],
                                                      ITEM["shortDescription"], ITEM["notes"])),
              "redacted report, no original or owner prose")

    report = json.loads(content["json"])
    scenario, = report["scenarios"]
    definition, = scenario["definitions"]
    assessment, = scenario["reviews"]
    CHECK(report["case_id"] == saved["case_id"] and scenario["id"] == saved["id"]
          and scenario["digest"] == saved["digest"] and scenario["stale"]
          and definition["historical"] and assessment["historical"]
          and definition["advisory"] == pin and definition["basis_citation"] == saved["basis_citation"]
          and definition["basis_sha256"] == pin["passage_sha256"], "historical JSON basis")
    CHECK([(r["entry_id"], r["entry_sha256"], r["latest_review"]) for r in report["advisory_reviews"]]
          == [(first["decision_id"], first["decision_sha256"], False),
              (latest["decision_id"], latest["decision_sha256"], True)],
          "report distinguishes the selected and latest owner decisions")
    original = report["advisory_reviews"][0]
    CHECK(original["inventory_id"] == first["inventory_id"] and original["asset_digest"] == first["asset_digest"]
          and original["finding"] == first["finding"], "linked original and inventory")

    # Scope the check to the investigation. Merely listing both decisions in
    # the independent review history would not prove which one it cited.
    study = content["markdown"].split("## Investigations\n", 1)[1].split("\n## ", 1)[0]
    CHECK("Basis advisory. Historical True." in study and saved["id"] in study
          and all(pin[k] in study for k in ("id", "item_digest", "snapshot_id", "snapshot_digest",
                                            "decision_id", "decision_sha256", "passage_sha256"))
          and latest["decision_id"] not in study and latest["decision_sha256"] not in study,
          "historical Markdown basis")


def _reopen(http, base, saved, decisions):
    path = base + "/scenarios/" + saved["id"]
    CHECK(get(http, path) == saved, "exact historical investigation")
    detail = post(http, base + "/advisories/item", {"id": ITEM["cveID"]})
    CHECK(detail["decisions"] == decisions and detail["item"]["decision_id"] == decisions[-1]["decision_id"]
          and detail["passage"]["digest"] == saved["advisory"]["passage_sha256"],
          "both immutable reviews and original passage")
    _reports(http, base, saved, decisions)


def journey(profile):
    """Return the reviewed bytes, defense path, historical scenario and decision chain."""
    with client(profile) as http:
        base, source = create(http)
        raw = json.dumps(NOTICE).encode()
        catalog = attach(http, base, 2, raw)
        inventory = attach(http, base, 3, json.dumps(INVENTORY).encode())
        inbox = base + "/advisories/"
        for kind, original in (("kev", catalog), ("inventory", inventory)):
            post(http, inbox + "import", {"kind": kind, "origin": original, "previous_id": None,
                                          "expected_case_revision": REVISION})
        detail = post(http, inbox + "item", {"id": ITEM["cveID"]})
        selected = json.dumps(ITEM).encode()
        start = raw.index(selected)
        locator = {"kind": "record", "start": start, "end": start + len(selected),
                   "digest": sha256(selected).hexdigest()}
        CHECK(detail["passage"] == locator and detail["snapshot"]["origin"] == catalog, "exact catalog range")
        snapshot = detail["snapshot"]
        review = {"id": ITEM["cveID"], "item_digest": detail["item"]["digest"], "snapshot_id": snapshot["id"],
                  "expected_case_revision": REVISION, "inventory_id": detail["inventory"]["id"],
                  "asset_id": INVENTORY["assertions"][0]["asset_id"], "finding": origin(source),
                  "previous_id": None, "priority": "high", "state": "needs_evidence",
                  "reason": "Compare the local activity sample with inventory."}
        first = post(http, inbox + "review", review)["decision"]
        CHECK(first["asset_digest"] and first["finding"] == origin(source), "verified linked inputs")
        pin = {"id": ITEM["cveID"], "item_revision": detail["item"]["revision"], "item_digest": review["item_digest"],
               "snapshot_id": snapshot["id"], "snapshot_revision": snapshot["revision"],
               "snapshot_digest": snapshot["digest"], "decision_id": first["decision_id"],
               "decision_revision": first["revision"], "decision_sha256": first["decision_sha256"],
               "passage_kind": locator["kind"], "passage_sha256": locator["digest"]}
        citation = {**catalog, "start": start, "end": locator["end"]}
        request = {"expected_case_revision": REVISION, "basis": "advisory", "basis_citation": citation,
                   "advisory": pin, "title": "Version evidence", "question": "What evidence is missing?",
                   "stages": [{"id": "check", "question": "Is the version known?", "alternative": "Stale file"}]}
        study = post(http, base + "/scenarios", request)
        path = base + "/scenarios/" + study["id"]
        assessment = {"expected_revision": 1, "stage_id": "check", "conclusion": "insufficient",
                      "gaps": ["Missing version evidence"], "reason": "The local sample is inconclusive."}
        current = post(http, path + "/reviews", assessment)
        CHECK(not current["stale"] and not current["reviews"][0]["historical"] and current["advisory"] == pin
              and current["basis_citation"] == citation, "current reviewed basis")
        latest = post(http, inbox + "review", {**review, "previous_id": first["decision_id"], "state": "reviewing",
                                               "reason": "Reconsider after checking the version."})["decision"]
        CHECK(latest["revision"] == 2 and latest["decision_sha256"] != first["decision_sha256"], "later review")
        post(http, path + "/reviews", {**assessment, "expected_revision": current["revision"]}, status=409)
        saved = get(http, path)
        CHECK(saved["stale"] and saved["history"][0]["historical"] and saved["reviews"][0]["historical"]
              and saved["digest"] == current["digest"] and saved["advisory"] == pin
              and saved["history"][0]["definition"]["advisory"] == pin, "retired unchanged investigation")
        decisions = [first, latest]
        _reopen(http, base, saved, decisions)
        data = packages.package_from_case(http, base, REVISION)
    return data, base, saved, decisions


def restore(profile, data, base, saved, decisions):
    """Use a separate empty profile, then reopen through a fresh ASGI client."""
    with client(profile) as http:
        digest = sha256(data).hexdigest()
        preview = packages._send(http, data)
        CHECK(preview["format"] == "omniforge-case-v3" and preview["sha256"] == digest
              and preview["defense_entries"] == 6 and preview["defense_operations"] == 0,
              "two snapshots, two owner decisions, investigation and one stage review")
        case = packages._send(http, data, confirm=digest, status=201)
        CHECK(case["id"] == saved["case_id"] and case["revision"] == REVISION, "restored case identity")
    with client(profile) as http:
        _reopen(http, base, saved, decisions)
        CHECK(packages.package_from_case(http, base, REVISION) == data, "canonical v3 advisory re-export")

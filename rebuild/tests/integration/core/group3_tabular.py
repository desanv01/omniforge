"""Synthetic CSV and JSONL source windows through the disposable owner profile."""
from hashlib import sha256
from uuid import uuid4

from services.api.defense import recovery
from tests.contracts.detection import test_defense_source_tabular as samples
from tests.integration.core.group3_defense import CHECK, cases, client, post
from tests.integration.core.group3_recovery import package_from_case
from tests.integration.core.group3_research import get


def _attach(http, case, revision, shape, raw):
    mime = "text/csv" if shape == "csv" else "application/x-ndjson"
    result = http.post(case + "/artifacts", params={"expected_revision": revision},
                       files={"file": ("training." + shape, raw, mime)},
                       headers={"Idempotency-Key": str(uuid4())})
    saved = cases.ok(result, 201, "supplied source").json()
    CHECK(saved["publication_status"] == "committed" and sha256(raw).hexdigest() == saved["sha256"],
          "exact supplied original")
    return dict(association_id=saved["id"], association_revision=saved["revision"], sha256=saved["sha256"])


def _windows(http, shape, raw, records):
    created = post(http, cases.CASES, {"title": "Supplied records " + shape}, status=201)
    case = cases.CASES + "/" + created["id"]
    base = case + "/defense"
    path = base + "/windows"
    selected = samples.selection(raw, shape).model_dump(mode="json")
    selected["origin"] = _attach(http, case, 1, shape, raw)
    request = dict(expected_case_revision=2, selection=selected, project_audit=True)
    audit = post(http, path, request, "project")
    CHECK(audit == post(http, path, request, "project") == get(http, path + "/" + audit["id"])
          and audit["case_revision"] == 3 and len(audit["links"]) == len(records)
          and audit["evidence"]["status"] == "observed_supplied_window", "single frozen projection")
    for link, row in zip(audit["links"], records, strict=True):
        span = link["source"]
        CHECK(raw[span["start"]:span["end"]] == row and sha256(row).hexdigest() == span["sha256"],
              "exact supplied bytes for each projected event")
    alert_selection = {**selected, "channel": "alert"}
    alert_request = dict(expected_case_revision=3, selection=alert_selection)
    post(http, path, {**alert_request, "project_audit": True}, status=422)
    alert = post(http, path, alert_request)
    CHECK(alert == get(http, path + "/" + alert["id"]) and not alert["projection"] and not alert["links"]
          and alert["evidence"]["status"] == "observed_supplied_window"
          and alert["evidence"]["rule_attribution"] == "not_established"
          and {e["stable_id"] for e in alert["evidence"]["events"]}.isdisjoint(
              e["stable_id"] for e in audit["evidence"]["events"]), "separate alert observation")
    incomplete = _attach(http, case, 3, shape, raw[:-1])
    truncated = dict(expected_case_revision=4, selection={**selected, "origin": incomplete})
    post(http, path, {**truncated, "project_audit": True}, status=422)
    unresolved = post(http, path, truncated)
    CHECK(unresolved["evidence"]["status"] == "unresolved" and unresolved["evidence"]["events"] == []
          and unresolved["evidence"]["reasons"] == ["missing_terminal"]
          and len(get(http, path)["windows"]) == 3, "no accepted prefix or extra publication")
    rebuilt = recovery.decode(package_from_case(http, base, 4))
    blobs = rebuilt.package.blobs
    CHECK(rebuilt.appendix.entry_count == 3 and len(blobs) == 3
          and blobs[selected["origin"]["sha256"]] == raw and blobs[incomplete["sha256"]] == raw[:-1],
          "verified package retained both supplied originals")
    projection = blobs[audit["projection"]["sha256"]]
    for link in audit["links"]:
        span = link["projected"]
        CHECK(sha256(projection[span["start"]:span["end"]]).hexdigest() == span["sha256"],
              "projected recovery locator")
    return projection, audit["evidence"]["digest"]


def journey(profile):
    with client(profile) as http:
        csv, lines = [_windows(http, *example) for example in samples.examples()]
        CHECK(csv[0] == lines[0] and csv[1] != lines[1], "same evaluation, distinct source windows")

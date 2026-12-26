"""Compare a projection, then revisit the supplied byte ranges after recovery."""
from hashlib import sha256
import json
from uuid import UUID

from services.api.defense import archive_validation, store

from tests.integration.core import group3_recovery as backup
from tests.integration.core.group3_defense import CHECK, client, create, post, cases
from tests.integration.core.group3_research import get, origin
from tests.contracts.detection import test_defense_source_evidence as sample


def _check(http, base, saved, original):
    trail = saved["audit_trail"]
    CHECK(len(trail["links"]) == 2 and sha256(original).hexdigest() == trail["source"]["sha256"]
          and saved["association_id"] != trail["source"]["association_id"], "separate original and projection")
    known = {row["event_id"]: row for row in saved["result"]["rows"]}
    for link in trail["links"]:
        ref = link["source"]
        row = known[link["event_id"]]
        CHECK(all(link["projected"][key] == row[key] for key in ("event_id", "sha256", "start", "end"))
              and sha256(original[ref["start"]:ref["end"]]).hexdigest() == ref["sha256"], "two exact ranges")
    for kind in ("json", "markdown"):
        report = post(http, base + "/case-report", {"format": kind, "include_owner_text": False,
                                                   "expected_case_revision": 3})["content"]
        CHECK(trail["binding_sha256"] in report and trail["source"]["sha256"] in report
              and "_raw" not in report, "redacted linkage")
        if kind == "json":
            link = json.loads(report)["comparisons"][0]["audit_trace"]
            CHECK(link["ranges"][0]["source"]["sha256"] == trail["links"][0]["source"]["sha256"],
                  "report carries original locator")
    md = cases.ok(http.get(base + "/reports/" + saved["id"] + ".md"), 200, "trace report").text
    CHECK(trail["binding_sha256"] in md, "review export")


def _deny_resealed_link(data):
    # A self-consistent record seal and appendix seal cannot establish an
    # invented link. Verify structural admission separately from graph checks.
    decoded = backup.recovery.decode(data)
    appendix = json.loads(decoded.appendix.raw)
    item = next(e for e in appendix["entries"] if e["kind"] == "comparison")
    case_id = UUID(appendix["case_id"])
    row = archive_validation.parse_entry(item, case_id, UUID(int=0))
    item["body"]["audit_pin"]["binding_sha256"] = "0" * 64
    item["digest"] = store.entry_digest(row, item["body"])
    appendix["sha256"] = store.digest({k: v for k, v in appendix.items() if k != "sha256"})
    archive_validation.structure(appendix, case_id, appendix["case_revision"])
    try:
        backup.recovery.encode(decoded.package, appendix)
    except ValueError:
        return
    raise AssertionError("accepted a replaced audit binding")


def journey(profile):
    original = sample.envelope(sample.row(raw='{"action":"start","approved":false}'),
                               sample.row("two", raw='{"action":"start","approved":true}'))
    with client(profile) as http:
        base, item = create(http, original)
        selection = sample.supplied(original).model_dump(mode="json")
        selection["origin"] = origin(item)
        first = post(http, base + "/windows", {"expected_case_revision": 2, "selection": selection,
                                              "project_audit": True})
        request = {**item, **first["projection"], "expected_case_revision": 3}
        saved = post(http, base + "/comparisons", request)
        CHECK(saved["audit_trail"]["window_id"] == first["id"] and saved["audit_trail"]["links"] == first["links"],
              "derived projection trace")
        _check(http, base, saved, original)
        data = backup.package_from_case(http, base, 3)
        _deny_resealed_link(data)
        return data, base, saved, original


def restore(profile, data, base, saved, original):
    with client(profile) as http:
        receipt = backup._send(http, data)
        backup._send(http, data, confirm=receipt["sha256"], status=201)
        path = base + "/comparisons/" + saved["id"]
        verified = get(http, path)
        CHECK(verified["restored"] and verified["audit_trail"] == saved["audit_trail"], "restored source trace")
        _check(http, base, verified, original)
        repeated = post(http, path + "/rerun", {"expected_revision": 1})
        CHECK(repeated["audit_trail"] == saved["audit_trail"] and repeated["digest"] == saved["digest"],
              "reproduced linked comparison")

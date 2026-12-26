"""Portable defense history on independent, empty PostgreSQL destinations."""
from hashlib import sha256
from unittest.mock import patch
from uuid import uuid4

from sqlalchemy import text

from services.api import case_package, case_restore
from services.api.defense import archive, recovery
from tests.contracts.detection import test_defense_recovery as fixtures
from tests.integration.core.group3_defense import CHECK, cases, client, post, create
from tests.integration.core.group3_operations import advance
from tests.integration.core.group3_research import get, library, notices


TYPE = {"Content-Type": "application/json"}
DIGEST = "X-OmniForge-Package-SHA256"


def review(http, case, revision):
    return get(http, case + "/recovery-review?expected_revision=" + str(revision))


def download(http, case, checked, status=200):
    path = case + "/recovery-package?expected_revision=" + str(checked["revision"])
    result = cases.ok(http.get(path, headers={DIGEST: checked["confirmation"]}), status, "pinned download")
    if status == 200:
        CHECK(result.headers[DIGEST] == sha256(result.content).hexdigest() == checked["sha256"]
              and len(result.content) == checked["package_bytes"]
              and result.headers["cache-control"] == "private, no-store", "whole package")
        return result.content


def package_from_case(http, base, revision):
    case = base.removesuffix("/defense")
    return download(http, case, review(http, case, revision))


def check_sources(profile, online):
    from tests.integration.core import group3_verification
    with client(profile) as http:
        raw = package_from_case(http, online, 4)
        checked = recovery.decode(raw)
        CHECK(checked.appendix.operation_count == 3 and checked.appendix.entry_count >= 2
              and b"approval_digest" not in raw and b"credential_generation" not in raw, "inert sources")
        window, _ = group3_verification.windows(http)
        rebuilt = recovery.decode(package_from_case(http, window, 4))
        CHECK(rebuilt.appendix.entry_count >= 2 and len(rebuilt.package.blobs) == 3,
              "projected windows and both originals")


def capacity(profile):
    with client(profile) as http:
        base, origin = create(http, b"original")
        path = base.removesuffix("/defense")
        note = dict(expected_revision=2, association_id=origin["association_id"],
                    association_revision=origin["association_revision"], sha256=origin["sha256"],
                    start_byte=0, end_byte=4, text="Synthetic observation")
        with patch.object(case_package, "MAX_PACKAGE", 1):
            post(http, path + "/notes", note, "retained-note", 429)
        CHECK(get(http, path + "/notes")["items"] == [], "no partial note")
        post(http, path + "/notes", note, "retained-note", 201)

        def attach(revision, data, key, status):
            result = http.post(path + "/artifacts", params={"expected_revision": revision},
                               files={"file": ("history.txt", data, "text/plain")},
                               headers={"Idempotency-Key": key})
            return cases.ok(result, status, "capacity at revision " + str(revision)).json()

        for index in range(63):
            attach(3 + index, str(index).encode(), str(uuid4()), 201)
        denied = attach(66, b"distinct original 65", "capacity", 429)
        CHECK(denied["code"] == "defense_capacity", "reject new content")
        attach(66, b"original", "capacity", 201)
        sample = recovery.decode(package_from_case(http, base, 67))
        CHECK(len(sample.package.blobs) == 64 and len(sample.package.snapshot.origins) == 65,
              "duplicate content preserves exact package")


def export(profile):
    with client(profile) as http:
        base, selected = library(http)
        case = base.removesuffix("/defense")
        old = review(http, case, 2)
        saved = get(http, base + "/comparisons/" + selected)
        body = {"expected_revision": saved["revision"], "decision": "needs_evidence",
                "reason": "Check an additional sample."}
        reviewed = post(http, base + "/comparisons/" + selected + "/decisions", body)
        # The parent case revision did not change. The reviewed export did.
        download(http, case, old, status=409)
        start = {"comparison_id": selected, "expected_revision": reviewed["revision"], "expected_case_revision": 2}
        job = post(http, base + "/operations", start)
        paused = advance(http, base + "/operations", job, "reserve")
        advance(http, base + "/operations", paused, "pause")
        checked = review(http, case, 2)
        CHECK(checked["defense_entries"] >= 10 and checked["defense_operations"] == 1
              and checked["defense_exposures"] == 1 and not checked["contains_investigation_history"], "counts")
        data = download(http, case, checked)
        CHECK(all(word not in data for word in (b"authority_pin", b"approval_digest", b"credential_generation",
                                               b"key_hash", b"session_hash")), "no authority in export")
        cases.ok(http.post(cases.RESTORE + "/preview", content=data, headers=TYPE), 409, "occupied destination")
        # Include a current advisory, its asset review and independent stage records.
        other, _, _ = notices(http)
        CHECK(recovery.decode(package_from_case(http, other, 3)).appendix.entry_count >= 6, "study graph")
        return data, base, reviewed


def _send(http, data, *, confirm=None, key="restore-case", status=200):
    path = cases.RESTORE
    headers = dict(TYPE)
    if confirm is not None:
        headers.update({DIGEST: confirm, "Idempotency-Key": key})
    else:
        path += "/preview"
    return cases.ok(http.post(path, content=data, headers=headers), status, "review or restore").json()


def _empty(profile):
    with profile[1].connect() as conn:
        CHECK(conn.execute(text("""SELECT NOT EXISTS(SELECT FROM cases)
            AND NOT EXISTS(SELECT FROM case_grants) AND NOT EXISTS(SELECT FROM artifacts)
            AND NOT EXISTS(SELECT FROM defense_operations) AND NOT EXISTS(SELECT FROM defense_entries)
            AND NOT EXISTS(SELECT FROM defense_exposures)
            AND (SELECT state FROM case_restore)='pending'""")).scalar_one(), "pending without partial case")


def interrupted(profile, data):
    digest = sha256(data).hexdigest()
    with client(profile) as http:
        _send(http, data, confirm=digest, status=409)
        broken = data[:-1] + b"!"
        _send(http, broken, status=422)
        review = _send(http, data)
        CHECK(review["format"] == recovery.FORMAT and review["sha256"] == digest, "consent pin")
        _send(http, broken, confirm=digest, status=409)
        with patch.object(case_restore, "_stage", side_effect=OSError("synthetic disk full")):
            _send(http, data, confirm=digest, status=503)
        _empty(profile)
        insert = archive.insert

        def lose_ack(*args):
            insert(*args)
            raise OSError("synthetic interruption after staged entries")

        with patch.object(archive, "insert", side_effect=lose_ack):
            _send(http, data, confirm=digest, status=503)
        _empty(profile)


def finish(profile, data, base, saved):
    digest = sha256(data).hexdigest()
    with client(profile) as http:
        case = _send(http, data, confirm=digest, status=201)
        CHECK(case["id"] == saved["case_id"], "restored identity")
        CHECK(_send(http, data, confirm=digest, status=201) == case, "same-key replay")
        CHECK(_send(http, data, confirm=digest, key=str(uuid4()), status=201) == case, "fresh-key replay")
        CHECK(_send(http, data)["sha256"] == digest, "restored readback")
        CHECK(get(http, base + "/operations") == [], "no restored active operation")
        restored = get(http, base + "/comparisons/" + saved["id"])
        CHECK(restored["restored"] and restored["result"] == saved["result"]
              and restored["decisions"] == saved["decisions"], "decision and exact evaluation")
        CHECK(package_from_case(http, base, 2) == data, "canonical second export")
        rerun = post(http, base + "/comparisons/" + saved["id"] + "/rerun",
                     {"expected_revision": saved["revision"]})
        CHECK(rerun["result"] == saved["result"] and not rerun["restored"], "replay under new owner")
        _send(http, data, confirm=digest, status=409)


def legacy(profile, with_history):
    fixture = fixtures.RecoveryTests()
    fixture.setUp()
    package = fixture.with_history if with_history else fixture.base
    raw = package.encode()
    flags = "omniforge-case-v2" if with_history else "omniforge-case-v1"
    with client(profile) as http:
        item = _send(http, raw)
        CHECK(item["format"] == flags and item["package_bytes"] == len(raw)
              and item["contains_investigation_history"] is with_history, "legacy inclusions")
        case = _send(http, raw, confirm=item["sha256"], status=201)
        CHECK(http.get("/api/v1/ai/status").status_code == 404, "no live AI mount")
        base = cases.CASES + "/" + case["id"] + "/defense"
        data = package_from_case(http, base, case["revision"])
        decoded = recovery.decode(data, allow_history=True)
        CHECK(decoded.package.encode() == raw and decoded.base_format == flags
              and decoded.appendix.entry_count == 0, "legacy sealed into v3")
        return data


def reimport(profile, data):
    with client(profile) as http:
        preview = _send(http, data)
        CHECK(preview["contains_investigation_history"], "inert historical appendix")
        case = _send(http, data, confirm=preview["sha256"], status=201)
        base = cases.CASES + "/" + case["id"] + "/defense"
        CHECK(package_from_case(http, base, case["revision"]) == data, "inert v2 retained exactly")

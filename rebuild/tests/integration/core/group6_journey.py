"""Explicit disposable-profile bridge proof. No source reader, launcher or background work.

With the controller's synthetic pg(tag) tuple, call seed(profile), then
verify(restored_profile, pins). After a separate rehearsal decision, call
newer(restored_profile, pins) and verify(another_restore, later_pins).
Only export(profile, pins) returns bytes. The caller protects those bytes.
"""
from copy import deepcopy
from datetime import datetime
from hashlib import sha256
import json
import re
from uuid import uuid4

from infra.migration.training import training
from services.api.workbench import envelope, journal
from tests.integration.core import group3_recovery as recovery
from tests.integration.core.group5_workbench import Witness, cases, client, post, review

CHECK = cases.require
AFTER = "After switch – keep me"
CORRECTION = "Second review belongs to B. Confirmed after the switch."
DRAFT = "Pending editorial change"
PASSAGE = b"Review ready"
LATER = b"Third review"


def _sha(raw):
    return sha256(raw).hexdigest()


def _digest(data):
    return _sha(json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode())


def _fixture(staged=None):
    manifest, blobs = training()
    rows = {(item["kind"], item["key"]): item for item in manifest["items"] if item["scope"] == "North"}
    if staged is not None:
        rows, blobs = staged
    case = json.loads(rows["case", "1"]["data"]["payload"])
    note = rows["note", "1"]
    origin = rows["association", note["refs"][0]["key"]]["refs"][1]
    CHECK(origin == dict(kind="original", key="2", revision=1) and
          [r["kind"] for r in rows["report", "1"]["refs"]] == ["note", "finding", "retest", "detection"],
          "source citation and report order")
    files = {}
    for kind, key in (("original","1"), ("original","2"), ("report","1")):
        data = rows[kind, key]["data"]
        files[data["name"]] = blobs[data["sha256"]]
    expected = "Café 東京\r\nReview ready\r\nReview ready\r\n".encode()
    CHECK(files["A.txt"] == files["B.txt"] == expected and len(expected) == 42 and
          expected[14:26] == expected[28:40] == PASSAGE and note["data"] == dict(
              text="Second review belongs to B", start_byte=28, end_byte=40, passage_sha256=_sha(PASSAGE)),
          "source fixture")
    # The passive reader requires structured observations, separate from A/B.
    events = [dict(event_id=f"review-{i}", timestamp=f"2026-12-27T02:00:0{i}Z", entity="handbook",
                   event_type="review", outcome=outcome)
              for i, outcome in enumerate(("failure", "unknown", "success"), 1)]
    files["observations.json"] = json.dumps(dict(version=1, kind="json_logs", records=events),
                                            separators=(",", ":")).encode()
    # Review Link members must end in .py. Keep the actual cited origin B.txt
    # as the page and supply a separate, comments-only member for that view.
    files["Bridge.py"] = b"# Synthetic review label\r\n# Review ready\r\n"
    CHECK(files["Bridge.py"][28:40] == PASSAGE, "supplementary link member")
    return dict(source_sha256=_digest(manifest), title=case["title"], objective=case["question"],
                files=files, note=note["data"]["text"], finding=rows["finding","1"]["data"]["text"],
                retest=rows["retest","1"]["data"]["text"])


def _guard(profile):
    area = profile[0].artifact_root
    CHECK(area.name == "artifacts" and area.parent.name == "core" and
          re.fullmatch(r"OmniForge-Workbench-QA-[0-9]{8}-[A-Za-z0-9]{1,39}", area.parent.parent.name),
          "disposable Workbench QA root required")


def _get(http, path):
    return cases.ok(http.get(path), 200, "authorized lookup").json()


def _path(pins):
    return cases.CASES + "/" + pins["case_id"]


def _attach(http, pins, name, raw):
    resp = http.post(_path(pins) + "/artifacts", params={"expected_revision": pins["revision"]},
                     files={"file": (name, raw, "application/json" if name.endswith(".json") else "text/plain")},
                     headers={"Idempotency-Key": str(uuid4())})
    item = cases.ok(resp, 201, "committed attachment").json()
    CHECK(item["case_id"] == pins["case_id"] and item["original_name"] == name
          and item["publication_status"] == "committed" and item["sha256"] == _sha(raw)
          and item["bytes"] == len(raw), "attachment identity")
    pins["origins"][name] = {k: item[k] for k in ("id","revision","artifact_id","source_id","imported_at","sha256")}
    pins["revision"] += 1


def _citation(pins, name="B.txt"):
    item = pins["origins"][name]
    return dict(association_id=item["id"], association_revision=item["revision"], sha256=item["sha256"],
                start_byte=28, end_byte=40)


class _Workbench:
    """Session-bound access is always reacquired. No grants enter the stored pins."""

    def __init__(self, http, pins):
        self.http, self.pins = http, pins
        self.url = _path(pins) + "/workbench/work"
        state = post(http, self.url, dict(expected_revision=pins["revision"], access_revision=None,
                                         generation=0, action="state", payload={}))
        self.access = state["access_revision"]
        self.records = state["result"]["records"]
        self.generation = state["generation"]
        CHECK(self.generation == len(self.records) == len(pins["entries"]), "case generation")

    def call(self, action, payload, *, write=False):
        response = post(self.http, self.url, dict(expected_revision=self.pins["revision"],
                        access_revision=self.access, generation=self.generation, action=action, payload=payload))
        CHECK(response["case_revision"] == self.pins["revision"] and response["access_revision"] == self.access
              and response["generation"] == self.generation + int(write), "current scope")
        if write:
            self.generation += 1
            identity = response["result"]["id"]
            self.pins["entries"].append(dict(id=identity, kind=action, revision=self.pins["revision"]))
            return identity
        return response["result"]

    def observation(self, index):
        args = dict(association_id=self.pins["origins"]["observations.json"]["id"], kind="json_logs")
        item = self.call("inspect", args)["observations"][index-1]
        CHECK(item["fields"]["event_id"] == f"review-{index}", "observation identity")
        return dict(args, observation_id=item["id"])


def _review(http, pins, action, payload):
    path = _path(pins)
    grant = _get(http, path + "/review/links")["access_revision"]
    response = review.workspace(http, path, grant, pins["revision"], pins["review_version"], action, payload)
    pins["review_version"] += int(action in ("source_commit", "edit_draft"))
    CHECK(response["version"] == pins["review_version"], "review version")
    return response["result"]


def _draft(pins):
    return dict(snapshot_id=pins["snapshot"], member_id=pins["member"], parent_id=None,
                base_sha256=pins["origins"]["B.txt"]["sha256"], reason="Pending revision",
                edits=[dict(start_byte=28, end_byte=40, replacement=DRAFT)])


def seed_staged(profile, root):
    """Read back the published rehearsal through its scoped reader before API writes.

    The private paired installation is a quarantined, disposable destination.
    The host must withhold it from normal navigation until verify succeeds.
    """
    from infra.migration import candidate
    _guard(profile)
    manifest, blobs = training()
    params = dict(owner=str(uuid4()), workspace=str(uuid4()), operation=str(uuid4()),
                  check=lambda scope: scope in ("North", "South"))
    candidate.run(root, manifest, blobs, **params, batch_size=4)
    result = candidate.compare(root, manifest, blobs, **params)
    CHECK(result["ready"] and not result["actions_enabled"], "unverified staging")
    params["check"] = lambda scope: scope == "North"
    observed, bodies = {}, {}
    for row in manifest["items"]:
        if row["scope"] != "North" or row["kind"] == "excluded":
            continue
        record = candidate.read(root, manifest, blobs, **params,
                                **{k: row[k] for k in ("scope", "kind", "key", "revision")})
        CHECK(all(record[k] == v for k, v in row.items()) and not record["actions_enabled"],
              "staged content drift")
        observed[row["kind"], row["key"]] = record
        if "artifact" in record:
            bodies[_sha(record["artifact"])] = record["artifact"]
    fixture = _fixture((observed, bodies))
    CHECK(fixture == _fixture(), "different projection")
    pins = _seed(profile, interrupted=False, fixture=fixture)
    verify(profile, pins)
    return pins


def seed(profile):
    """Project the training case into a fresh paired profile under its own new identities."""
    return _seed(profile, interrupted=False)


def resume(profile):
    """Continue this specific interrupted synthetic upload before Review publication."""
    return _seed(profile, interrupted=True)


def _seed(profile, interrupted, fixture=None):
    _guard(profile)
    if fixture is None:
        fixture = _fixture()
    with client(profile, Witness()) as http:
        current = _get(http, cases.CASES)["items"]
        if interrupted:
            CHECK(len(current) == 1 and current[0]["revision"] == 5 and current[0]["title"] == fixture["title"]
                  and current[0]["objective"] == fixture["objective"], "interrupted synthetic case")
            case = current[0]
        else:
            CHECK(not current, "empty synthetic destination")
            case = post(http, cases.CASES, dict(title=fixture["title"], objective=fixture["objective"]), status=201)
        pins = dict(case_id=case["id"], revision=case["revision"], source_sha256=fixture["source_sha256"],
                    review_version=0, origins={}, entries=[], after_case_id=None, draft_id=None)
        if interrupted:
            entries = _get(http, _path(pins) + "/artifacts")["items"]
            CHECK(len(entries) == 4 and not _get(http, _path(pins) + "/review/links")["items"],
                  "unpublished synthetic case")
            for item in entries:
                pins["origins"][item["original_name"]] = {
                    k: item[k] for k in ("id","revision","artifact_id","source_id","imported_at","sha256")}
            _check_files(http, pins, {"files": {k:v for k,v in fixture["files"].items() if k != "Bridge.py"}})
            _Workbench(http, pins)
            CHECK(not _review(http, pins, "state", {})["items"], "unpublished review")
        for name, raw in fixture["files"].items():
            if name not in pins["origins"]:
                _attach(http, pins, name, raw)
        links = _path(pins) + "/review/links"
        link = post(http, links, dict(expected_revision=pins["revision"], reason="Compare second labels.",
                    access_revision=_get(http, links)["access_revision"], page=_citation(pins),
                    member=_citation(pins, "Bridge.py")), status=201)
        pins["link"] = link["id"]
        member = _citation(pins)
        selection = dict(mode="files", repository="Handbook", revision=None,
                         origins=[{k: member[k] for k in ("association_id", "association_revision", "sha256")}])
        manifest = _review(http, pins, "source_preview", selection)
        pins["member"] = manifest["members"][0]["id"]
        pins["snapshot"] = _review(http, pins, "source_commit",
                                    dict(selection, manifest_sha256=manifest["manifest_sha256"]))["id"]
        work = _Workbench(http, pins)
        work.call("research_note", dict(member, passage_sha256=_sha(PASSAGE), text=fixture["note"],
                                        expires_at=None), write=True)
        finding = work.call("finding", dict(work.observation(1), title=fixture["finding"],
                            severity="low", reason="The initial supplied status disagrees."), write=True)
        review_id = work.call("finding_review", dict(finding_id=finding, previous_id=finding, decision="contradicts",
                              severity="medium", reason="The second reading contradicts the first."), write=True)
        work.call("finding_retest", dict(work.observation(2), finding_id=finding, previous_id=review_id,
                  outcome="unknown", reason=fixture["retest"]), write=True)
    return _pin(profile, pins)


def newer(profile, pins):
    """Create later work on the verified copy. Preserve the original pins for rollback."""
    CHECK(not pins["after_case_id"], "newer work already present")
    verify(profile, pins)
    pins = deepcopy(pins)
    with client(profile, Witness()) as http:
        after = post(http, cases.CASES, {"title": AFTER}, status=201)
        pins["after_case_id"] = after["id"]
        work = _Workbench(http, pins)
        note, finding, _, prior = [entry["id"] for entry in pins["entries"]]
        work.call("research_correction", dict(previous_id=note, text=CORRECTION, expires_at=None), write=True)
        _attach(http, pins, "C.txt", LATER)
        work = _Workbench(http, pins)
        work.call("finding_retest", dict(work.observation(3), finding_id=finding, previous_id=prior,
                  outcome="not_observed", reason="Third observation after the switch."), write=True)
        pins["draft_id"] = _review(http, pins, "edit_draft", _draft(pins))["id"]
    return _pin(profile, pins)


def _verify_records(work, pins, fixture):
    rows = work.records
    expected = ["research_note", "finding", "finding_review", "finding_retest"]
    if pins["after_case_id"]:
        expected += ["research_correction", "finding_retest"]
    CHECK([row["kind"] for row in rows] == expected, "ordered case history")
    for i, (row, pin) in enumerate(zip(rows, pins["entries"], strict=True), 1):
        CHECK(row["id"] == pin["id"] and row["generation"] == i and row["case_revision"] == pin["revision"]
              and row["kind"] == pin["kind"], "immutable entry")
    citation = dict(_citation(pins), passage_sha256=_sha(PASSAGE), text=fixture["note"], expires_at=None)
    CHECK(rows[0]["data"] == citation and rows[0]["references"] == [], "B second citation")
    passage = work.call("passage", dict(association_id=citation["association_id"], start_byte=28, end_byte=40))
    CHECK(passage["text"] == "Review ready" and passage["passage_sha256"] == citation["passage_sha256"],
          "live byte range")
    finding, decision, retest = rows[1:4]
    CHECK(finding["data"]["title"] == fixture["finding"] and decision["data"]["decision"] == "contradicts"
          and decision["references"] == [finding["id"]] and retest["data"]["reason"] == fixture["retest"]
          and retest["references"] == [finding["id"], decision["id"]] and retest["data"]["outcome"] == "unknown",
          "contrary finding and initial retest")
    observations = [finding, retest]
    if pins["after_case_id"]:
        correction, later = rows[4:]
        CHECK(correction["references"] == [rows[0]["id"]] and correction["data"] == dict(citation, text=CORRECTION),
              "corrected note retains citation")
        CHECK(later["references"] == [finding["id"], retest["id"]] and later["data"]["outcome"] == "not_observed",
              "later retest")
        observations.append(later)
    for index, record in enumerate(observations, 1):
        ref = work.observation(index)
        CHECK(all(record["data"][k] == v for k,v in ref.items()), "recomputed observation")


def _check_files(http, pins, fixture):
    files = dict(fixture["files"])
    if pins["after_case_id"]:
        files["C.txt"] = LATER
    origins = pins["origins"]
    CHECK(set(origins) == set(files), "expected attachments")
    a, b = origins["A.txt"], origins["B.txt"]
    CHECK(a["id"] != b["id"] and a["source_id"] != b["source_id"] and a["artifact_id"] == b["artifact_id"],
          "equal bytes retain separate origins")
    chronology = []
    for name, raw in files.items():
        pin = origins[name]
        path = "/api/v1/artifacts/" + pin["id"]
        item = _get(http, path)
        CHECK(item["original_name"] == name and item["case_id"] == pins["case_id"]
              and all(item[k] == v for k,v in pin.items()), "reopened association")
        chronology.append(datetime.fromisoformat(item["imported_at"]))
        read = cases.ok(http.get(path + "/ranges", params={"start_byte":0, "end_byte":len(raw)}), 200, "original")
        CHECK(read.content == raw and _sha(raw) == pin["sha256"], "reopened artifact bytes")
    CHECK(all(a < b for a,b in zip(chronology,chronology[1:])), "unambiguous import order")
    return files


def _check_review(http, pins):
    detail = _path(pins) + "/review/links/" + pins["link"]
    link = _get(http, detail)
    for side, name in (("page","B.txt"),("member","Bridge.py")):
        CHECK(all(link[side][k] == v for k,v in _citation(pins, name).items())
              and link[side]["text"] == "Review ready", "ordered origins and exact ranges")
    located = _review(http, pins, "source_locate", dict(snapshot_id=pins["snapshot"], member_id=pins["member"],
                       text="Review ready", occurrence=2))
    CHECK((located["start_byte"], located["end_byte"], located["passage_sha256"]) == (28,40,_sha(PASSAGE)),
          "second member hit")
    report = _review(http, pins, "report", {})
    CHECK(report["counts"]["links"] == 1 and report["counts"]["snapshots"] == 1
          and DRAFT not in str(report), "redacted report")
    if pins["draft_id"]:
        state = _review(http, pins, "state", {})
        drafts = [row for row in state["items"] if row["kind"] == "draft"]
        CHECK(len(drafts) == 1 and drafts[0]["id"] == pins["draft_id"] and drafts[0]["data"] == _draft(pins),
              "retained private draft")
        proposal = _review(http, pins, "edit_preview", dict(_draft(pins), draft_id=pins["draft_id"]))
        CHECK(proposal["text"].endswith(DRAFT + "\r\n"), "draft can reopen")
    return report


def _denials(http, witness, pins):
    path = _path(pins)
    for suffix, code in (("/package","review_package_required"),("/report.md","review_report_required")):
        response = cases.ok(http.get(path+suffix), 409, "lossy export refused")
        CHECK(response.json()["code"] == code, "export limitation")
    detail = "/review/links/" + pins["link"]
    if pins["after_case_id"]:
        cases.ok(http.get(cases.CASES + "/" + pins["after_case_id"] + detail), 404, "cross-case link")
    cases.ok(http.get(path+detail, headers={"X-OmniForge-Principal":str(uuid4())}), 403, "unrelated principal")
    # Admit a request and revoke before the response can release its passages.
    witness.until = witness.probes + 2
    denied = cases.ok(http.get(path+detail), 401, "revoked during read")
    CHECK(PASSAGE not in denied.content and pins["link"].encode() not in denied.content, "no stale content")


def _audit(profile, pins):
    _guard(profile)
    fixture = _fixture()
    CHECK(pins["source_sha256"] == fixture["source_sha256"], "source inventory")
    witness = Witness()
    with client(profile, witness) as http:
        cases_by_id = {row["id"]:row for row in _get(http, cases.CASES)["items"]}
        case = cases_by_id[pins["case_id"]]
        CHECK(case["title"] == fixture["title"] and case["objective"] == fixture["objective"]
              and case["revision"] == pins["revision"], "current case")
        CHECK(set(cases_by_id) == {pins["case_id"], pins["after_case_id"]} - {None}, "installed cases")
        if pins["after_case_id"]:
            CHECK(cases_by_id[pins["after_case_id"]]["title"] == AFTER, "post-switch case")
        files = _check_files(http, pins, fixture)
        work = _Workbench(http, pins)
        _verify_records(work, pins, fixture)
        report = _check_review(http, pins)
        preview = recovery.review(http, _path(pins), pins["revision"])
        wire = recovery.download(http, _path(pins), preview)
        package, defense, summary, appendix, records = envelope.decode(wire, validators=journal.validators())
        CHECK(summary.format == "omniforge-case-v5" and records["records"] == work.records
              and summary.workbench_entries == len(work.records), "portable Workbench history")
        CHECK(summary.excluded_drafts == int(bool(pins["draft_id"])) and DRAFT.encode() not in wire
              and not any(r["kind"] == "draft" for r in appendix["records"]), "portable draft exclusion")
        CHECK(str(package.snapshot.case.id) == pins["case_id"] and package.snapshot.case.revision == pins["revision"]
              and package.snapshot.case.title == fixture["title"] and package.snapshot.case.objective == fixture["objective"]
              and len(package.snapshot.origins) == len(files), "export scope")
        for origin in package.snapshot.origins:
            name = origin.original_name
            CHECK(str(origin.id) == pins["origins"][name]["id"] and package.blobs[origin.sha256] == files[name],
                  "exact exported association")
        CHECK(len(appendix["links"]) == 1 and appendix["links"][0]["id"] == pins["link"]
              and appendix["links"][0]["page"] == _citation(pins)
              and appendix["links"][0]["member"] == _citation(pins, "Bridge.py"), "exported link")
        CHECK(len(appendix["records"]) == 1 and appendix["records"][0]["id"] == pins["snapshot"],
              "exported review snapshot")
        _denials(http, witness, pins)
    # A fresh restore rotates local grants. Prior grant-bound activity can disappear
    # from the portable view while committed records and underlying bytes must agree.
    stable = _digest(dict(cases=cases_by_id, snapshot=package.snapshot.model_dump(mode="json"),
                          records=records, links=appendix["links"], review_records=appendix["records"],
                          report=report, excluded_drafts=summary.excluded_drafts))
    return wire, dict(semantic_sha256=stable, package_sha256=_sha(wire), report_sha256=_digest(report),
                      ordered_files=list(files), citation_origin="B.txt", start_byte=28, end_byte=40,
                      committed_entries=len(work.records), installed_cases=len(cases_by_id),
                      excluded_drafts=summary.excluded_drafts, review_activity=summary.review_activity,
                      unrelated_principal_denied=True, revoked_during_read=True)


def _pin(profile, pins):
    _, observed = _audit(profile, pins)
    return dict(pins, proof=observed)


def _verified(profile, pins):
    wire, observed = _audit(profile, pins)
    CHECK(observed["semantic_sha256"] == pins["proof"]["semantic_sha256"], "restored content comparison")
    return wire, observed


def verify(profile, pins):
    """Check the installed copy, including newer work absent from a one-case package."""
    return _verified(profile, pins)[1]


def export(profile, pins):
    """Return verified v5 bytes for the controller to protect. Never includes the private draft."""
    return _verified(profile, pins)[0]

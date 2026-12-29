"""Only this immutable training member may cross into the optional detached editor."""
from hashlib import sha256
import re

from infra.ide.workbench_guest import TRAINING
from services.api import db
from services.api.ai_disclosure import compact
from services.api.errors import Problem
from services.api.review import contracts, edits, journal

NAME = "training.txt"
BASE = TRAINING
SHA = sha256(BASE).hexdigest()
REASON = "Reviewed detached training change"
_LINE = re.compile(rb"Workbench training\n[A-Za-z0-9][A-Za-z0-9 .,()-]{0,119}\n")


def check(ok):
    if not ok:
        raise Problem(409, "ide_changed", "conflict", "Reopen the training member and review the current version.")


def candidate(raw):
    check(type(raw) is bytes and raw != BASE and _LINE.fullmatch(raw))
    edits._validate_text(BASE, BASE, raw)
    return raw.decode()


def project(links, snapshot_id, member_id):
    """Reopen the authorized Review series. Never transfer bytes from its data store."""
    j = journal.Journal(links)
    series = edits._series(j, (snapshot_id, member_id))
    check(series.member["path"] == NAME and len(series.tree.files) == 1)
    raw, parent_sha = series.version(series.head)
    member = series.member
    check(series.tree.files[0].executable is False and series.tree.content_for(NAME) == BASE
          and member["origin_sha256"] == SHA and member["sha256"] == SHA and raw == BASE)
    return dict(snapshot_id=snapshot_id, member_id=member_id, parent_id=series.head, base_sha256=SHA,
                snapshot_sha256=series.tree.snapshot_sha256, parent_snapshot_sha256=parent_sha,
                version=j.version, path=NAME, line=2)


def _proposal(source, raw):
    change = dict(start_byte=0, end_byte=len(BASE), replacement=candidate(raw))
    return dict(snapshot_id=source["snapshot_id"], member_id=source["member_id"],
                parent_id=source["parent_id"], base_sha256=SHA, reason=REASON, edits=[change])


def preview(links, source, raw):
    check(project(links, source["snapshot_id"], source["member_id"]) == source)
    result = edits.dispatch(journal.Journal(links), "edit_preview", _proposal(source, raw))
    check(result["sha256"] == sha256(raw).hexdigest())
    return dict(before=BASE.decode(), after=result["text"], sha256=result["sha256"],
                preview_sha256=result["preview_sha256"], changed_lines=result["changed_lines"])


def commit(links, source, raw, preview_sha256, binding, operation):
    """Recheck the complete proposal inside the publication transaction."""
    checked = preview(links, source, raw)
    check(checked["preview_sha256"] == preview_sha256)
    payload = dict(_proposal(source, raw), preview_sha256=preview_sha256)
    request = contracts.Work.model_validate_json(compact(dict(action="edit_publish", payload=payload,
        expected_revision=links.revision, version=source["version"], access_revision=str(links.access_revision))))
    j = journal.Journal(links)
    j.current(request)
    j.require_slot()
    result = edits.dispatch(j, "edit_publish", payload)
    journal.finish(j, request, db.digest(["ide-review-copy", operation]), db.digest(payload), binding, result)
    return result["id"]


def receipt(source, copy_id, digest, engine):
    return dict(snapshot_id=source["snapshot_id"], member_id=source["member_id"],
                parent_id=source["parent_id"], snapshot_sha256=source["snapshot_sha256"],
                copy_id=copy_id, base_sha256=SHA, result_sha256=digest, engine=engine,
                path=NAME, line=2, settled=True)


def saved_receipt(links, source, copy_id, engine):
    """Reopen the published version, even if a later rollback changed the head."""
    series = edits._series(journal.Journal(links), (source["snapshot_id"], source["member_id"]))
    raw, _ = series.version(copy_id)
    copy = series.copies[copy_id]
    check(series.tree.snapshot_sha256 == source["snapshot_sha256"] and series.member["path"] == NAME
          and series.tree.content_for(NAME) == BASE and copy["operation"] == "publish"
          and copy["parent_id"] == source["parent_id"] and copy["base_sha256"] == SHA
          and copy["reason"] == REASON and _LINE.fullmatch(raw) and raw != BASE)
    return receipt(source, copy_id, sha256(raw).hexdigest(), engine)


def verify_receipt(record, package, review, engine):
    """Recover an inert cross-reference. No lease or runtime is reissued."""
    data = record["data"]
    rows = {r["id"]: r for r in review["records"]}
    snap, copy = rows[data["snapshot_id"]], rows[data["copy_id"]]
    metadata, result = snap["data"], copy["data"]
    member, = metadata["members"]
    original = next((a for a in package.snapshot.origins if str(a.id) == member["association_id"]), None)
    expected = receipt(dict(snapshot_id=snap["id"], member_id=member["id"], parent_id=result["parent_id"],
        snapshot_sha256=metadata["snapshot_sha256"]), copy["id"], result["sha256"], engine)
    raw = result["text"].encode()
    if (record["references"] or record["kind"] != "ide_receipt" or snap["kind"] != "snapshot"
            or copy["kind"] != "copy" or result["operation"] != "publish" or result["reason"] != REASON
            or original is None or original.sha256 != SHA or original.original_name != NAME
            or original.revision != member["association_revision"] or package.blobs[SHA] != BASE
            or member["path"] != NAME or member["sha256"] != SHA or member["origin_sha256"] != SHA
            or member["encoding"] != "utf-8" or member["newline"] != "lf"
            or result["member_id"] != member["id"] or result["snapshot_id"] != snap["id"]
            or result["base_sha256"] != SHA or not _LINE.fullmatch(raw) or raw == BASE
            or result["sha256"] != sha256(raw).hexdigest() or compact(data) != compact(expected)):
        raise ValueError("Invalid detached exercise receipt")

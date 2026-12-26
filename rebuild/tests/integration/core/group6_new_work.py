"""Protected, read-only new-work evidence for group6_journey's two-case QA fixture.

The controller keeps the returned digest separately and provides an independently
restored paired profile to verify(). No installation, draft publication or replay.
The fixture must be quiescent except for these authenticated reads. This is not
an atomic two-database snapshot. The separate stopped backup supplies that proof.
"""
from hashlib import sha256 as digest
import os
from pathlib import Path
import re

from infra.core import install_profile as install
from infra.core import workbench_backup as backup, workbench_backup_stream as stream
from infra.core.install_profile import need
from services.api.review import envelope as v4
from services.api.workbench import envelope as v5, journal
from tests.integration.core import group6_journey as journey


_DOMAIN = b"OmniForge-Group6-Synthetic-New-Work-v1\n"
_LIMIT = 3 * stream.CHUNK
_OMISSIONS = ("other cases and profiles", "login, credentials, grants and approvals",
              "live jobs, sessions and replay state", "other drafts", "installation and database state")


def _sha(raw):
    return digest(raw).hexdigest()


def _target(profile, pins, path, ports, *, new):
    journey._guard(profile)
    need(pins["after_case_id"] and pins["after_case_id"] != pins["case_id"] and pins["draft_id"]
         and pins["proof"]["installed_cases"] == 2 and pins["proof"]["excluded_drafts"] == 1,
         "new_work_required")
    root = profile[0].artifact_root.parent.parent
    backup._archive(path, root, ports, new=new)
    if not new:
        need(backup._file(path, ports) <= _LIMIT, "new_work_limit")


def _capture(profile, pins):
    # Deliberately use the application-native format. With no Workbench records
    # the second case is v4. Never fabricate a Workbench entry to obtain v5.
    north = journey.export(profile, pins)
    with journey.client(profile, journey.Witness()) as http:
        path = journey.cases.CASES + "/" + pins["after_case_id"]
        preview = journey.recovery.review(http, path, 1)
        after = journey.recovery.download(http, path, preview)
        state = journey._review(http, pins, "state", {})
        drafts = [item for item in state["items"] if item["kind"] == "draft"]
        need(len(drafts) == 1 and drafts[0]["id"] == pins["draft_id"] and not drafts[0]["archived"]
             and drafts[0]["data"] == journey._draft(pins), "new_work_draft")
        item = drafts[0]
        display = journey._review(http, pins, "edit_preview", dict(item["data"], draft_id=item["id"]))
        # Whitelist the display and edit proposal. Never persist the grant-bound
        # preview hash or the rest of the workspace response.
        draft = install.encoded(dict(case_id=pins["case_id"], case_revision=pins["revision"],
            review_version=pins["review_version"], id=item["id"], at=item["at"],
            proposal=item["data"], text=display["text"], sha256=display["sha256"]))
    return north, after, draft


def _describe(raw, decoded, work=None):
    package, defense, summary, review = decoded
    case = package.snapshot.case
    need(len(raw) <= stream.CHUNK and summary.sha256 == _sha(raw)
         and not summary.contains_investigation_history and not summary.defense_operations
         and not summary.defense_entries, "unexpected_new_work")
    # Grant-scoped Review receipts can disappear on fresh enrollment. Retain
    # their exact bytes in the package and compare all committed content.
    content = dict(snapshot=package.snapshot.model_dump(mode="json"),
                   blobs={key: _sha(value) for key, value in package.blobs.items()},
                   defense=defense.sha256, workbench=work,
                   review={k: v for k, v in review.items() if k not in ("activity", "sha256")})
    return dict(case_id=str(case.id), revision=case.revision, format=summary.format,
                bytes=len(raw), sha256=summary.sha256, semantic_sha256=install.digest(content),
                workbench_generation=work["generation"] if work else 0,
                review_version=review["version"], review_activity=len(review["activity"]),
                excluded_drafts=summary.excluded_drafts)


def _manifest(pins, north, after, draft):
    # Independent native decoders validate whole blobs, references, ordering
    # and record seals. Validate the omitted draft against those decoded bytes.
    first = v5.decode(north, validators=journal.validators())
    second = v4.decode(after)
    a = _describe(north, first[:4], first[4])
    b = _describe(after, second)
    need(a["case_id"] == pins["case_id"] and a["revision"] == pins["revision"]
         and a["review_version"] == pins["review_version"] and a["excluded_drafts"] == 1
         and a["workbench_generation"] == len(pins["entries"]) == 6
         and [row["id"] for row in first[4]["records"]] == [pin["id"] for pin in pins["entries"]]
         and first[2].workbench_excluded_drafts == 0
         and b["case_id"] == pins["after_case_id"] and b["revision"] == 1
         and second[0].snapshot.case.title == journey.AFTER and not b["excluded_drafts"]
         and not second[3]["records"] and not second[3]["links"], "new_work_scope")
    origins = {origin.original_name: origin for origin in first[0].snapshot.origins}
    c = origins["C.txt"]
    need(first[0].blobs[c.sha256] == b"Third review" and str(c.id) == pins["origins"]["C.txt"]["id"],
         "new_work_attachment")
    original = origins["B.txt"]
    raw = first[0].blobs[original.sha256]
    note, correction = first[4]["records"][0], first[4]["records"][4]
    need(note["kind"] == "research_note" and correction["kind"] == "research_correction"
         and correction["references"] == [note["id"]] and correction["data"]["text"] == journey.CORRECTION
         and correction["data"]["association_id"] == str(original.id)
         and (correction["data"]["start_byte"], correction["data"]["end_byte"]) == (28, 40)
         and raw[28:40] == b"Review ready" and first[4]["records"][-1]["kind"] == "finding_retest",
         "new_work_history")
    snapshot, = first[3]["records"]
    member, = snapshot["data"]["members"]
    need(snapshot["id"] == pins["snapshot"] and member["id"] == pins["member"]
         and member["association_id"] == str(original.id) and member["sha256"] == original.sha256
         and member["editable"], "new_work_member")
    saved = install.decode(draft)
    revised = raw[:28] + journey.DRAFT.encode("utf-8") + raw[40:]
    need(isinstance(saved["at"], str) and 0 < len(saved["at"]) <= 40 and draft == install.encoded(dict(
        case_id=a["case_id"], case_revision=a["revision"], review_version=a["review_version"],
        id=pins["draft_id"], at=saved["at"], proposal=journey._draft(pins),
        text=revised.decode("utf-8"), sha256=_sha(revised))), "new_work_draft")
    return dict(schema="synthetic-new-work-v1", protection="windows-current-user", replay=False,
                reader="group6_new_work.verify", source_sha256=pins["source_sha256"],
                north=a, after=b, draft=dict(sha256=_sha(draft), bytes=len(draft),
                    display_sha256=_sha(revised), included=1, mode="display-and-edits-only"),
                omissions=list(_OMISSIONS))


def _read(path, ports, expected, pins):
    need(type(expected) is str and re.fullmatch("[0-9a-f]{64}", expected), "new_work_digest")
    with path.open("rb") as file:
        info = os.fstat(file.fileno())
        need(os.path.samestat(info, path.lstat()) and info.st_nlink == 1
             and 0 < info.st_size <= _LIMIT and backup._file(path, ports) == info.st_size, "new_work_file")
        need(_sha(file.read(info.st_size + 1)) == expected, "new_work_digest")
        file.seek(0)
        frames = stream.Frames(file, writing=False)
        need(frames.take() == _DOMAIN, "wrong_export")
        header, north, after, draft = (frames.take() for _ in range(4))
        frames.finish(expected)
        need(frames.size == info.st_size and os.path.samestat(info, path.lstat()), "new_work_file")
    manifest = _manifest(pins, north, after, draft)
    need(header == install.encoded(manifest), "new_work_manifest")
    return manifest, frames.size


def create(profile, pins, absolute_path, ports):
    """Create an exclusive DPAPI-protected export and verify the closed file against fresh reads."""
    with backup._redacted():
        path = Path(absolute_path)
        _target(profile, pins, path, ports, new=True)
        sections = _capture(profile, pins)
        header = install.encoded(_manifest(pins, *sections))
        _target(profile, pins, path, ports, new=True)
        with path.open("xb") as file:
            ports.private(path)
            frames = stream.Frames(file, writing=True)
            for frame in (_DOMAIN, header, *sections, b"complete"):
                frames.put(frame)
            file.flush()
            os.fsync(file.fileno())
        return verify(profile, pins, path, ports, frames.fingerprint.hexdigest())


def verify(profile, pins, path, ports, sha256):
    """Reopen with the external digest, then compare against the supplied paired copy."""
    with backup._redacted():
        path = Path(path)
        _target(profile, pins, path, ports, new=False)
        stored, size = _read(path, ports, sha256, pins)
        fresh = _manifest(pins, *_capture(profile, pins))
        need(all(stored[name]["semantic_sha256"] == fresh[name]["semantic_sha256"]
                 for name in ("north", "after")) and stored["draft"] == fresh["draft"],
             "new_work_changed")
        return dict(stored, status="readback-matched", sha256=sha256, bytes=size,
                    exact_package_matches={name: stored[name]["sha256"] == fresh[name]["sha256"]
                                           for name in ("north", "after")})

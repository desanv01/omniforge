"""Immutable, case-scoped source profiles, datasets, filters and rule revisions.

Save and replay own two short transactions around detached preparation. Ordinary
open and comparison binding check current grants, immutable metadata and ranges
without rerunning any rule. A selected historical revision remains historical.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from uuid import UUID

from sqlalchemy import text

from . import library_evidence as evidence
from .engine_inputs import MAX_BYTES, EngineError, digest, encoded
from .library_models import (
    AnalysisRecord, DatasetSpec, Draft, ExclusionRequest, ExclusionReview, FilterSpec, Item, Listing, ProfileSpec, Replay,
    ReplayResult, Restore, Revise, Save, Saved, Summary,
)
from .library_refs import Pin, Pins
from .store import corrupt, decode, stale, unavailable


__all__ = ["Save", "Revise", "Restore", "Replay", "ReplayResult", "Item", "Listing", "Pin", "Pins",
           "save", "revise", "restore", "detail", "overview", "replay", "validate_snapshot",
           "validate_materialization", "labels_for", "validate_result", "exclusions"]

_KINDS = {"library_profile", "library_filter", "library_rule", "library_dataset"}
_REVIEW = "library_exclusions"


def _saved(row, body):
    if row["kind"] not in _KINDS:
        unavailable()
    try:
        item = Saved.model_validate_json(encoded(body))
        if (row["kind"] == "library_" + item.spec.kind and row["title"] == item.title
                and item.model_dump(mode="json") == body):
            return item
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
        pass
    corrupt()


def _pin(row, body):
    return Pin(id=row["series_id"], revision=row["revision"], digest=digest(["defense-library-v1", body]))


@dataclass(frozen=True)
class _Version:
    row: object
    pin: Pin
    saved: Saved
    historical: bool


def _version(log, series_id, revision=None, *, expected=None, kind=None, current=False):
    entries = log.series(series_id)
    if not entries or entries[0][0]["kind"] not in _KINDS:
        unavailable()
    if kind is not None and entries[0][0]["kind"] != "library_" + kind:
        unavailable()
    chosen = len(entries) if revision is None else revision
    if type(chosen) is not int or not 1 <= chosen <= len(entries) or current and chosen != len(entries):
        stale()
    row, body = entries[chosen - 1]
    if (row["series_id"] != series_id or row["case_id"] != log.case_id or row["owner_id"] != log.owner
            or row["revision"] != chosen or row["kind"] != entries[0][0]["kind"]
            or entries[0][0]["id"] != series_id):
        corrupt()
    saved, pin = _saved(row, body), _pin(row, body)
    if expected is not None and pin != expected:
        stale()
    parent = _pin(*entries[chosen - 2]) if chosen > 1 else None
    if saved.parent != parent or row["parent_id"] != (entries[chosen - 2][0]["id"] if parent else None):
        corrupt()
    if saved.restored_from:
        ref = saved.restored_from
        if ref.id != series_id or ref.revision >= chosen:
            corrupt()
        original = entries[ref.revision - 1]
        historical = _saved(*original)
        if (_pin(*original) != ref or historical.spec != saved.spec or historical.title != saved.title
                or historical.snapshot != saved.snapshot):
            corrupt()
    return _Version(row, pin, saved, chosen != len(entries))


def _pinned(log, pin, kind, *, current):
    return _version(log, pin.id, pin.revision, expected=pin, kind=kind, current=current)


def _resolve(log, spec, *, current):
    linked = None
    if isinstance(spec, ProfileSpec):
        profile = spec
    else:
        linked = _pinned(log, spec.profile, "profile", current=current)
        profile = linked.saved.spec
    data = evidence.capture(log, profile, spec.tuning if isinstance(spec, DatasetSpec) else None)
    if linked is not None:
        evidence.validate_binding(linked.saved, data)
    return data, bool(linked and linked.historical)


def _reviewed(log, source):
    return log.conn.execute(text("""SELECT EXISTS(SELECT 1 FROM defense_exposures
        WHERE case_id=:case AND sha256=:source)"""), {"case": log.case_id, "source": source}).scalar_one()


def _display(log, version):
    data, historical_profile = _resolve(log, version.saved.spec, current=False)
    evidence.validate_binding(version.saved, data)
    return Item(**version.saved.model_dump(), **version.pin.model_dump(), case_id=log.case_id,
                created_at=version.row["created_at"], author="Owner", historical=version.historical,
                stale_profile=historical_profile, blind_status="not_established",
                evaluation_reviewed=_reviewed(log, data.profile.origin.sha256))


def validate_snapshot(log, item_id: UUID, revision: int | None = None) -> Item:
    """Portable recovery pass after restoring references in the authorized case."""
    return _display(log, _version(log, item_id, revision))


def detail(log, item_id: UUID, revision: int | None = None) -> Item:
    return validate_snapshot(log, item_id, revision)


def validate_materialization(item: Item, profile: Item, original: bytes, tuning: bytes | None = None):
    """Rebuild imported metadata outside a transaction, before admitting a package.

    Inputs are the immutable versions and bytes captured by the import owner.
    A second current-grant check is required before publishing them.
    """
    if (not isinstance(profile.spec, ProfileSpec) or profile.case_id != item.case_id
            or (item.pin() if isinstance(item.spec, ProfileSpec) else item.spec.profile) != profile.pin()):
        corrupt()
    tuning_pin = item.spec.tuning if isinstance(item.spec, DatasetSpec) else None
    if (type(original) is not bytes or tuning is not None and type(tuning) is not bytes
            or len(original) + len(tuning or b"") > MAX_BYTES
            or sha256(original).hexdigest() != profile.spec.origin.sha256
            or (sha256(tuning).hexdigest() if tuning is not None else None)
            != (tuning_pin.sha256 if tuning_pin else None)):
        corrupt()
    for value in (profile, item):
        normalized = value.model_dump(mode="json", include=set(Saved.model_fields))
        admitted = Saved.model_validate_json(encoded(normalized))
        if (admitted.model_dump(mode="json") != normalized
                or digest(["defense-library-v1", normalized]) != value.digest):
            corrupt()
    data = evidence.Capture(profile.spec, original, tuning)
    if (evidence.prepare(profile.spec, data) != profile.snapshot
            or not isinstance(item.spec, ProfileSpec) and evidence.prepare(item.spec, data) != item.snapshot):
        corrupt()


def overview(log) -> Listing:
    rows = log.conn.execute(text("""SELECT *,max(revision) OVER (PARTITION BY series_id) AS head
        FROM defense_entries WHERE case_id=:case AND owner_id=:owner
        AND kind IN ('library_profile','library_dataset','library_filter','library_rule')
        ORDER BY created_at DESC,id LIMIT 512"""), {"case": log.case_id, "owner": log.owner}).mappings()
    items = []
    for row in rows:
        body = decode(row)
        items.append(Summary(**_pin(row, body).model_dump(), kind=row["kind"].removeprefix("library_"),
                             title=row["title"], created_at=row["created_at"], historical=row["head"] != row["revision"]))
    return Listing(case_id=log.case_id, items=items)


def _prior(log, old):
    if old["state"] != "committed":
        stale()
    row, _ = log.read(old["entry_id"])
    return detail(log, row["series_id"], row["revision"])


@dataclass(frozen=True)
class _Draft:
    value: Draft
    parent: Pin | None
    restored: Pin | None
    data: evidence.Capture


def _proposal(log, item_id, request):
    restored = parent = previous = None
    if item_id is None:
        if request.expected_case_revision != log.case_revision:
            stale()
    else:
        previous = _version(log, item_id, request.expected_revision, current=True)
        parent = previous.pin
    if isinstance(request, Restore):
        restored = request.source
        if restored.id != item_id or restored.revision >= parent.revision:
            stale()
        source = _version(log, item_id, restored.revision, expected=restored)
        draft = Draft(title=source.saved.title, reason=request.reason, spec=source.saved.spec)
    else:
        draft = Draft.model_validate_json(encoded(request.model_dump(mode="json", include=set(Draft.model_fields))))
    if previous and previous.saved.spec.kind != draft.spec.kind:
        raise EngineError("library_kind_mismatch")
    data, _ = _resolve(log, draft.spec, current=True)
    return _Draft(draft, parent, restored, data), previous.row if previous else None


def _exposure(log, draft):
    # Filter counts reveal information even without opening the matching rows.
    if isinstance(draft.value.spec, FilterSpec):
        return log.reveal(draft.data.profile.origin.sha256, "library_filter")
    if not isinstance(draft.value.spec, DatasetSpec):
        return False
    spec = draft.value.spec
    source = draft.data.profile.origin.sha256
    if spec.tuning:
        log.reveal(spec.tuning.sha256, "library_tuning")
    if spec.corrections:
        return log.reveal(source, "library_correction")
    return _reviewed(log, source)


def exclusions(session, key: str, request: ExclusionRequest) -> ExclusionReview:
    """Review omissions and aggregate clock disagreements without revealing labels."""
    wire = request.model_dump(mode="json")
    spec = DatasetSpec(kind="dataset", profile=request.profile, tuning=request.tuning)
    with session.transaction(write=True) as log:
        _, previous = log.operation(_REVIEW, key, wire)
        if request.expected_case_revision != log.case_revision:
            stale()
        data, _ = _resolve(log, spec, current=True)
        case, revision = log.case_id, log.case_revision
    members, _, _, clocks = evidence.membership(data)
    result = evidence.review(case, revision, spec, data, members, clocks)
    scope = {"digest": result.review_sha256}
    if clocks and previous and bytes(previous["scope"]) != encoded(scope):
        # Reproduce only an existing V1 receipt. It cannot authorize a new
        # write requiring clock review. Never issue a fresh V1 for these rows.
        result = evidence.review(case, revision, spec, data, members, None)
        scope = {"digest": result.review_sha256}
    with session.transaction(write=True) as log:
        args, prior = log.operation(_REVIEW, key, wire)
        if ((log.case_id, log.case_revision) != (case, revision)
                or _resolve(log, spec, current=True)[0] != data):
            stale()
        if prior:
            if prior["state"] != "previewed" or bytes(prior["scope"]) != encoded(scope):
                stale()
        elif previous:
            stale()
        else:
            log.finish(args, None, scope, phase="previewed")
    return result


def require_preview(log, action, request, scope):
    """Check the request before recomputation and the exact scope before release."""
    seen = log.conn.execute(text("""SELECT EXISTS(SELECT 1 FROM defense_operations
        WHERE case_id=:case AND owner_id=:owner AND action=:action AND request_digest=:request
        AND state='previewed' AND (:pending OR scope=:scope))"""),
        {"case": log.case_id, "owner": log.owner, "action": action,
         "request": digest([action, request]), "pending": scope is None, "scope": encoded(scope)}).scalar_one()
    if not seen:
        stale()


def _write(session, key, item_id, request, action):
    # Preserve historical request digests when no new review is supplied.
    pin = getattr(request, "exclusion_review_sha256", None)
    wire = [str(item_id), request.model_dump(mode="json", exclude=set() if pin else {"exclusion_review_sha256"})]
    with session.transaction(write=True) as log:
        _, old = log.operation(action, key, wire)
        if old:
            return _prior(log, old)
        draft, _ = _proposal(log, item_id, request)
        case, revision = log.case_id, log.case_revision
    # Deliberate CPU boundary. Original bytes and model inputs are detached.
    spec = draft.value.spec
    review = None
    if isinstance(spec, DatasetSpec) and not isinstance(request, Restore):
        snapshot, clocks = evidence.prepare_dataset(spec, draft.data)
        if snapshot.excluded or clocks:
            review = evidence.review(case, revision, spec, draft.data, snapshot.members, clocks)
            if not spec.acknowledge_exclusions or pin != review.review_sha256:
                raise EngineError("review_exclusions", 409)
    else:
        snapshot = evidence.prepare(spec, draft.data)
    if review is None and pin is not None:
        stale()
    with session.transaction(write=True) as log:
        args, old = log.operation(action, key, wire)
        if old:
            return _prior(log, old)
        checked, previous = _proposal(log, item_id, request)
        if checked != draft:
            stale()
        if review:
            if log.case_revision != review.case_revision or log.case_id != review.case_id:
                stale()
            reviewed = ExclusionRequest(expected_case_revision=review.case_revision, profile=review.profile,
                                        tuning=review.tuning)
            require_preview(log, _REVIEW, reviewed.model_dump(mode="json"), {"digest": review.review_sha256})
        saved = Saved(**draft.value.model_dump(), parent=draft.parent, restored_from=draft.restored,
                      prior_exposure=_exposure(log, draft), snapshot=snapshot)
        body = saved.model_dump(mode="json")
        entry = log.append("library_" + saved.spec.kind, saved.title, body, previous=previous)
        log.finish(args, entry, {"item": str(item_id or entry), "kind": saved.spec.kind})
        return detail(log, item_id or entry)


def save(session, key: str, request: Save) -> Item:
    return _write(session, key, None, request, "library_save")


def revise(session, key: str, item_id: UUID, request: Revise) -> Item:
    return _write(session, key, item_id, request, "library_revise")


def restore(session, key: str, item_id: UUID, request: Restore) -> Item:
    return _write(session, key, item_id, request, "library_restore")


def _current_query(log, item_id, request):
    version = _version(log, item_id, request.expected_revision, current=True)
    if not isinstance(version.saved.snapshot, AnalysisRecord):
        raise EngineError("not_saved_filter")
    data, _ = _resolve(log, version.saved.spec, current=True)
    evidence.validate_binding(version.saved, data)
    return version.pin, version.saved, data


def replay_capture(log, pin):
    request = Replay(expected_revision=pin.revision)
    current, saved, data = _current_query(log, pin.id, request)
    if current != pin or not isinstance(saved.spec, FilterSpec):
        stale()
    return data, saved.spec.query, saved.snapshot.receipt.receipt()


def replay(session, key: str, item_id: UUID, request: Replay) -> ReplayResult:
    wire = [str(item_id), request.model_dump(mode="json")]
    with session.transaction(write=True) as log:
        log.operation("library_replay", key, wire)
        pinned, saved, data = _current_query(log, item_id, request)
    report = evidence.replay_analysis(saved, data)
    scope = {"item": str(item_id), "result_sha256": report["receipt"]["result_sha256"]}
    with session.transaction(write=True) as log:
        args, old = log.operation("library_replay", key, wire)
        if _current_query(log, item_id, request) != (pinned, saved, data):
            stale()
        if old:
            if old["state"] != "previewed" or bytes(old["scope"]) != encoded(scope):
                stale()
        else:
            log.finish(args, None, scope, phase="previewed")
        # The replay discloses evaluation rows just like an interactive preview.
        log.reveal(data.profile.origin.sha256, "library_replay")
        return ReplayResult(item=pinned, preview=report)


def _binding(log, selection, original, tuning, current):
    refs = selection.library
    if type(refs) is not Pins:
        stale()
    dataset = _pinned(log, refs.dataset, "dataset", current=current)
    saved = dataset.saved
    data, _ = _resolve(log, saved.spec, current=current)
    origins = tuple(selection.origins())
    expected = (data.profile.origin,) + ((saved.spec.tuning,) if saved.spec.tuning is not None else ())
    if (origins != expected or selection.options != data.profile.options
            or data.original != original or data.tuning != tuning):
        stale()
    evidence.validate_binding(saved, data)
    identities = set()
    for pin, rule in ((refs.baseline, selection.baseline), (refs.candidate, selection.candidate)):
        version = _pinned(log, pin, "rule", current=current)
        if version.saved.spec.profile != saved.spec.profile or version.saved.spec.rule != rule:
            stale()
        evidence.validate_binding(version.saved, data, require_current_evaluator=current)
        identities.add((version.saved.snapshot.evaluator, version.saved.snapshot.backend))
    if len(identities) != 1:
        stale()
    return saved, identities.pop()


def labels_for(log, selection, original: bytes, tuning: bytes | None, *, current=True) -> dict[str, str] | None:
    """Recheck all selected pins in both capture transactions. Never use request labels."""
    if getattr(selection, "library", None) is None:
        return None
    saved, _ = _binding(log, selection, original, tuning, current)
    return evidence.corrections(saved.spec, saved.snapshot.members)


def validate_result(log, selection, original: bytes, tuning: bytes | None, result: dict):
    """Historic open. Match the exact scored rows, exclusions, labels and rules."""
    if getattr(selection, "library", None) is None:
        return
    saved, identity = _binding(log, selection, original, tuning, False)
    manifest = saved.snapshot
    accepted, excluded = [], []
    for member in manifest.members:
        if member.split != "evaluation":
            continue
        ref = (member.event_id, member.start, member.end, member.sha256)
        if member.exclusion is None:
            accepted.append(ref)
        else:
            excluded.append((*ref, member.exclusion))
    try:
        locators = [(r["event_id"], r["start"], r["end"], r["sha256"]) for r in result["rows"]]
        omitted = [(r["event_id"], r["start"], r["end"], r["sha256"], r["reason"]) for r in result["excluded"]]
        labels = digest([[r["event_id"], r["label"]] for r in result["rows"]])
        if ((result["engine"], result["backend"]) != identity
                or result["source_sha256"] != selection.sha256
                or result["tuning"]["source_sha256"] != selection.tuning_sha256
                or result["tuning"]["total"] != manifest.tuning or result["total"] != manifest.evaluation
                or accepted != locators or excluded != omitted or labels != manifest.label_revision_sha256
                or result["label_revision_sha256"] != labels or result["split_sha256"] != manifest.split_sha256
                or result["mapping_sha256"] != manifest.mapping_sha256
                or result["baseline_rule_sha256"] != digest(selection.baseline.model_dump())
                or result["candidate_rule_sha256"] != digest(selection.candidate.model_dump())):
            corrupt()
    except (KeyError, TypeError, ValueError):
        corrupt()

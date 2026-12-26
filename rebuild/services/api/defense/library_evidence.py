"""Case-library capture, deterministic preparation and passive custody checks."""
from dataclasses import dataclass
from hashlib import sha256

from . import analysis, engine
from .engine_inputs import (
    MAX_BYTES, MAX_ROWS, EngineError, digest, encoded, overlap_keys, records,
)
from .library_models import (
    AnalysisRecord, ClockDisagreements, DatasetSpec, ExclusionReview, ExclusionSelection, FilterSpec, FrozenRule, Manifest,
    Member, PreviewSeal, ProfileSpec, RuleSpec, Saved, Spec,
)
from .store import corrupt, stale


@dataclass(frozen=True, slots=True)
class Capture:
    profile: ProfileSpec
    original: bytes
    tuning: bytes | None

    @property
    def options(self):
        return self.profile.options.model_dump(exclude_none=True)

    @property
    def mapping(self):
        return digest(["defense-map-v1", self.options])

    @property
    def split(self):
        return digest(["defense-split-v1", "event", self.profile.origin.sha256,
                       sha256(self.tuning).hexdigest() if self.tuning is not None else None, self.mapping])


def capture(log, profile: ProfileSpec, tuning=None) -> Capture:
    """Only re-read the currently granted committed origins, never parse events here."""
    original = log.origin(profile.origin)
    other = None
    if tuning is not None:
        if tuning.association_id == profile.origin.association_id:
            raise EngineError("split_overlap")
        other = log.origin(tuning, limit=MAX_BYTES - len(original))
        if sha256(other).hexdigest() != tuning.sha256:
            stale()
    if sha256(original).hexdigest() != profile.origin.sha256:
        stale()
    return Capture(profile, original, other)


def _query(spec):
    return spec.query.model_dump(exclude_none=True) if isinstance(spec, FilterSpec) else {"limit": 1}


def _analysis_record(kind, report):
    receipt = report["receipt"].copy()
    seal = PreviewSeal(schema_version=receipt.pop("schema"), **receipt)
    return AnalysisRecord(kind=kind, receipt=seal, **{key: report[key] for key in
                          ("total", "accepted", "filtered", "returned", "capped", "status", "quality")})


def _rule_record(spec: RuleSpec, data: Capture) -> FrozenRule:
    rule = spec.rule.model_dump()
    supplied = spec.raw_source is not None
    raw = spec.raw_source.encode() if supplied else encoded(rule)
    return FrozenRule(kind="rule", evaluator=engine.ENGINE, backend=engine._BACKEND,
                      mapping_sha256=data.mapping, normalized_sha256=digest(rule),
                      source_sha256=sha256(raw).hexdigest(),
                      source_format="supplied_json" if supplied else "canonical_json", approval="not_approved")


def _members(rows, split, options):
    selected, excluded, quality = engine._selection(rows, options)
    if not selected:
        raise EngineError("empty_selection")
    reasons = {item["start"]: item["reason"] for item in excluded}
    return [Member(event_id=row.event_id, split=split, **row.locator,
                   projection_sha256=digest(row.fields),
                   group_sha256=digest(row.group_id.casefold()) if row.group_id else None,
                   exclusion=reasons.get(row.locator["start"])) for row in rows], selected, quality["clock_disagreement"]


def corrections(spec: DatasetSpec, members) -> dict[str, str]:
    accepted = {m.event_id: m.sha256 for m in members if m.split == "evaluation" and m.exclusion is None}
    if any(accepted.get(c.event_id) != c.sha256 for c in spec.corrections):
        raise EngineError("label_source_mismatch")
    return {c.event_id: c.label for c in spec.corrections}


def membership(data: Capture):
    """Use exactly the same strict, unfiltered event split for review and freeze."""
    options = data.options
    rows = records(data.original, options)
    members, selected, evaluation_clocks = _members(rows, "evaluation", options)
    tuning_count = tuning_clocks = 0
    if data.tuning is not None:
        tuning = records(data.tuning, options)
        if len(rows) + len(tuning) > MAX_ROWS:
            raise EngineError("too_many_events", 413)
        if overlap_keys(rows) & overlap_keys(tuning):
            raise EngineError("split_overlap")
        extra, controls, tuning_clocks = _members(tuning, "tuning", options)
        members.extend(extra)
        tuning_count = len(controls)
    # With no query and no observation, only contradictory clocks make an
    # accepted row partial. The counts come from the same strict selection.
    clocks = (ClockDisagreements(evaluation=evaluation_clocks, tuning=tuning_clocks)
              if evaluation_clocks or tuning_clocks else None)
    return members, selected, tuning_count, clocks


def review(case_id, revision, spec: DatasetSpec, data: Capture, members,
           clocks: ClockDisagreements | None) -> ExclusionReview:
    # Explicit projection: neither included identities nor label, feature or
    # group fingerprints enter the response or the review digest.
    excluded = [{"split": m.split, "event_id": m.event_id, "start": m.start, "end": m.end,
                 "sha256": m.sha256, "reason": m.exclusion} for m in members if m.exclusion]
    body = dict(case_id=case_id, case_revision=revision, profile=spec.profile, origin=data.profile.origin,
                tuning=spec.tuning, mapping_sha256=data.mapping, split_sha256=data.split, excluded=excluded,
                clock_disagreements=clocks)
    wire = ExclusionSelection(**body).model_dump(mode="json")
    schema = "defense-exclusion-review-v2" if clocks else "defense-exclusion-review-v1"
    return ExclusionReview(**body, review_sha256=digest([schema, wire]))


def prepare_dataset(spec: DatasetSpec, data: Capture) -> tuple[Manifest, ClockDisagreements | None]:
    members, selected, tuning_count, clocks = membership(data)
    excluded = len(members) - len(selected) - tuning_count
    if excluded and not spec.acknowledge_exclusions:
        raise EngineError("review_exclusions", 409)
    overrides = corrections(spec, members)
    labels = [[row.event_id, overrides.get(row.event_id, row.label)] for row in selected]
    manifest = Manifest(kind="dataset", scoring="event", label_origin="attachment", members=members,
                        evaluation=len(selected), tuning=tuning_count, excluded=excluded,
                        mapping_sha256=data.mapping, split_sha256=data.split, label_revision_sha256=digest(labels))
    return manifest, clocks


def prepare(spec: Spec, data: Capture):
    """Parsing, analysis and overlap work must run outside the database transaction."""
    if isinstance(spec, DatasetSpec):
        return prepare_dataset(spec, data)[0]
    if isinstance(spec, RuleSpec):
        return _rule_record(spec, data)
    report = analysis.preview(data.original, options=data.options, query=_query(spec))
    return _analysis_record(spec.kind, report)


def replay_analysis(saved: Saved, data: Capture) -> dict:
    if not isinstance(saved.snapshot, AnalysisRecord):
        raise EngineError("not_saved_filter")
    report = analysis.replay(data.original, options=data.options, query=_query(saved.spec),
                             expected_receipt=saved.snapshot.receipt.receipt())
    if _analysis_record(saved.spec.kind, report) != saved.snapshot:
        corrupt()
    return report


def validate_binding(saved: Saved, data: Capture, *, require_current_evaluator=False):
    """Validate saved pins and exact locators without running the evaluator or a query."""
    spec, snapshot = saved.spec, saved.snapshot
    if isinstance(snapshot, FrozenRule):
        # A historic result is readable under the version it names. A new
        # comparison must use a rule frozen against today's exact evaluator.
        current = _rule_record(spec, data)
        if require_current_evaluator and (snapshot.backend, snapshot.evaluator) != (current.backend, current.evaluator):
            stale()
        if current.model_copy(update={"backend": snapshot.backend, "evaluator": snapshot.evaluator}) != snapshot:
            corrupt()
        return
    if isinstance(snapshot, AnalysisRecord):
        if (snapshot.receipt.mapping_sha256 != data.mapping
                or snapshot.receipt.source_sha256 != data.profile.origin.sha256
                or snapshot.receipt.query_sha256 != digest(analysis._query(_query(spec)))
                or snapshot.receipt.observation_sha256 != digest(None)):
            corrupt()
        return
    if snapshot.mapping_sha256 != data.mapping or snapshot.split_sha256 != data.split:
        corrupt()
    last = {"evaluation": 0, "tuning": 0}
    seen = {"evaluation": {}, "tuning": {}}
    projected = {"evaluation": set(), "tuning": set()}
    counts = {"evaluation": 0, "tuning": 0}
    for member in snapshot.members:
        split = member.split
        raw = data.original if split == "evaluation" else data.tuning
        if (raw is None or not last[split] <= member.start < member.end <= len(raw)
                or sha256(raw[member.start:member.end]).hexdigest() != member.sha256
                or (split == "evaluation" and last["tuning"])):
            corrupt()
        last[split] = member.end
        previous = seen[split].get(member.event_id)
        if ((previous is not None) != (member.exclusion == "duplicate")
                or previous is not None and previous != member.sha256):
            corrupt()
        seen[split][member.event_id] = member.sha256
        projected[split].update((("event", member.event_id.casefold()), ("bytes", member.sha256),
                                 ("projection", member.projection_sha256)))
        if member.group_sha256:
            projected[split].add(("group", member.group_sha256))
        counts[split] += member.exclusion is None
    if (not snapshot.evaluation or projected["evaluation"] & projected["tuning"]
            or (counts["evaluation"], counts["tuning"]) != (snapshot.evaluation, snapshot.tuning)
            or bool(snapshot.tuning) != (data.tuning is not None)
            or snapshot.excluded != len(snapshot.members) - sum(counts.values())
            or snapshot.excluded and not spec.acknowledge_exclusions):
        corrupt()
    corrections(spec, snapshot.members)

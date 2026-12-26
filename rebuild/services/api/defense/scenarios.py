"""Append-only local investigations in the caller's current case transaction.

Definitions, decisions and failures are immutable log entries. Dependencies
and historic status are derived from the entire ordered series on each read.
No stage text is ever interpreted as instructions, a query or an action.
"""
from hashlib import sha256
import json
from uuid import UUID

from sqlalchemy import text

from services.api.errors import Problem
from . import comparisons, inbox, intel
from .contracts import Origin, Summary
from .engine_inputs import MAX_BYTES, encoded, instant_utc
from .scenarios_models import (
    Citation, Correlation, Definition, DefinitionHistory, Review, ReviewHistory, Revise,
    SavedDefinition, SavedReview, Scenario, ScenarioList, SourceCounts, StageStatus, Start, TimelineItem,
)
from .store import capacity, corrupt, decode, message, stale, unavailable


__all__ = ["Start", "Revise", "Review", "Scenario", "ScenarioList", "start", "revise",
           "review", "detail", "overview", "validate_history"]

_MAX_ORIGINS = 16
_MAX_COMPARISONS = 8
_MAX_HISTORY_BYTES = 1024 * 1024
_MAX_ORIGINAL_BYTES = 8 * 1024 * 1024


def _invalid():
    raise Problem(422, "scenario_invalid", "validation",
                  "Review the selected stage, evidence and study basis.")


def _correlation(raw, index):
    # The fixed detector itself verifies source, mapping, subject format,
    # per-event timestamps, and the exact inclusive 60-second window.
    from infra.detection import auth_failure_correlation as detector

    try:
        report = detector.report(raw)
        result = json.loads(report)
        return Correlation(evidence_index=index, digest=sha256(report).hexdigest(), rule=result["rule_version"],
                           outcome=result["outcome"], witnesses=len(result["correlations"]),
                           failures=result["admitted_failure_count"], source_completeness=result["source_completeness"],
                           actual_alert=result["actual_alert"], negative_verdict=result["negative_verdict"])
    except (ValueError, TypeError, RecursionError, OverflowError, KeyError):
        pass
    _invalid()


class _Advisories:
    """One verified inbox index, scoped to this transaction or immutable replay."""

    def __init__(self, log):
        # Package validation and case reports supply complete scoped groups.
        # Never fall through to a live database when replaying an archive.
        if hasattr(log, "groups"):
            entries = [(r, b) for series in log.groups.values()
                       for r, b in series if r["kind"] in inbox.KINDS]
        else:
            entries = [(r, decode(r)) for r in inbox._rows(log, full=True)]
        if any(r["case_id"] != log.case_id or r["owner_id"] != log.owner for r, _ in entries):
            corrupt()
        self.index = inbox._checked(entries)
        self.passages = {}
        self.verified_inventories = set()
        self.verified_findings = set()

    def check(self, log, pin, citation, saved_at):
        series = self.index.reviews.get(pin.id, ())
        snapshot = self.index.entries.get(pin.snapshot_id)
        if (not snapshot or snapshot[0]["kind"] != "intel_kev"
                or snapshot[0]["revision"] != pin.snapshot_revision or pin.decision_revision > len(series)):
            stale()
        decision = series[pin.decision_revision - 1][1]
        cursor = snapshot[1]
        origin = inbox._origin(cursor)
        if (decision.decision_id != pin.decision_id or decision.snapshot_id != pin.snapshot_id
                or decision.decision_sha256 != pin.decision_sha256 or cursor["digest"] != pin.snapshot_digest
                or decision.item_digest != pin.item_digest
                or cursor["heads"].get(pin.id) != [pin.item_revision, False, pin.item_digest]
                or (citation.association_id, citation.association_revision, citation.sha256)
                != (origin.association_id, origin.association_revision, origin.sha256)):
            stale()
        # A newer decision, catalog, or linked inventory retires the launch.
        # On replay, the selected review must have been current at definition time.
        next_rows = []
        for history, version in ((series, pin.decision_revision),
                                 (self.index.feeds["kev"], pin.snapshot_revision)):
            if version < len(history):
                next_rows.append(history[version][0])
        if decision.asset_id:
            inventory, receipt = self.index.entries[decision.inventory_id]
            if decision.inventory_id not in self.verified_inventories:
                raw = log.origin(inbox._origin(receipt), limit=intel.MAX_BYTES)
                intel.replay(raw, receipt=receipt)
                self.verified_inventories.add(decision.inventory_id)
            version = inventory["revision"]
            inventories = self.index.feeds["inventory"]
            if version < len(inventories):
                next_rows.append(inventories[version][0])
        if decision.finding and decision.finding not in self.verified_findings:
            raw = log.origin(decision.finding, limit=intel.MAX_BYTES)
            if type(raw) is not bytes or len(raw) > intel.MAX_BYTES or sha256(raw).hexdigest() != decision.finding.sha256:
                corrupt()
            self.verified_findings.add(decision.finding)
        if saved_at is not None and (decision.created_at > saved_at
                                     or any(row["created_at"] < saved_at for row in next_rows)):
            corrupt()
        if pin.snapshot_id not in self.passages:
            raw = log.origin(origin, limit=intel.MAX_BYTES)
            intel.replay(raw, receipt=cursor)
            # Index only reviewed IDs. Retain no record text or source buffers.
            self.passages[pin.snapshot_id] = inbox.item_passages(raw, self.index.reviews)
        selected = self.passages[pin.snapshot_id].get(pin.id)
        if (not selected or (citation.start, citation.end, pin.passage_kind, pin.passage_sha256)
                != (selected.start, selected.end, selected.kind, selected.digest)):
            _invalid()
        return selected.digest, bool(next_rows)


class _Inputs:
    """One transaction-local set of reverified originals. No cross-request cache."""

    def __init__(self, log):
        self.log = log
        self.remaining = _MAX_ORIGINAL_BYTES
        self.artifacts = {}
        self.links = {}
        self.correlations = {}
        self.advisories = None

    def span(self, ref: Citation, *, whole=False):
        key = (ref.association_id, ref.association_revision, ref.sha256)
        if key not in self.artifacts:
            if len(self.artifacts) >= _MAX_ORIGINS:
                capacity()
            pin = Origin(association_id=ref.association_id, association_revision=ref.association_revision,
                         sha256=ref.sha256)
            raw = self.log.origin(pin, limit=min(MAX_BYTES, self.remaining))
            self.remaining -= len(raw)
            self.artifacts[key] = raw
        raw = self.artifacts[key]
        if ref.end > len(raw) or (whole and (ref.start or ref.end != len(raw))):
            _invalid()
        span = raw[ref.start:ref.end]
        # The case reader reopens a strict UTF-8 range. A digest alone cannot
        # make a split code point readable, even when both offsets are valid.
        try:
            span.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            pass
        else:
            return span
        _invalid()

    def definition(self, value, reason, saved_at=None):
        span_sha = comparison_digest = None
        changed = False
        if reason is not None:
            message(reason, "reason")
        if value.advisory is not None:
            if self.advisories is None:
                if hasattr(self.log, "groups"):
                    # The report/package graph can replay multiple scenarios.
                    if not hasattr(self.log, "_scenario_advisories"):
                        self.log._scenario_advisories = _Advisories(self.log)
                    self.advisories = self.log._scenario_advisories
                else:
                    self.advisories = _Advisories(self.log)
            span_sha, changed = self.advisories.check(self.log, value.advisory, value.basis_citation, saved_at)
        elif value.basis_citation is not None:
            span_sha = sha256(self.span(value.basis_citation)).hexdigest()
        if value.comparison_id is not None:
            if value.comparison_id not in self.links:
                if len(self.links) >= _MAX_COMPARISONS:
                    capacity()
                linked = comparisons.detail(self.log, value.comparison_id)
                self.links[value.comparison_id] = (linked.revision, linked.digest)
            revision, comparison_digest = self.links[value.comparison_id]
            if value.comparison_revision > revision:
                stale()
            changed = value.comparison_revision != revision
        return SavedDefinition(definition=value, reason=reason, basis_sha256=span_sha,
                               comparison_digest=comparison_digest), changed

    def review(self, value, definition_revision):
        spans, correlations = [], []
        for i, ref in enumerate(value.evidence):
            synthetic = ref.profile == "synthetic_auth_v1"
            span = self.span(ref, whole=synthetic)
            fingerprint = sha256(span).hexdigest()
            spans.append(fingerprint)
            if synthetic:
                if fingerprint not in self.correlations:
                    self.correlations[fingerprint] = _correlation(span, i)
                correlations.append(self.correlations[fingerprint].model_copy(update={"evidence_index": i}))
        return SavedReview(review=value, definition_revision=definition_revision,
                           evidence_sha256=spans, correlations=correlations)


def _status(stages, current):
    status, resolved = {}, set()
    for stage in stages:
        dependencies = [key for key in stage.depends_on if key not in resolved]
        active = current.get(stage.id)
        state = active.conclusion if active else ("blocked" if dependencies else "pending")
        if not dependencies and state in ("observed", "inferred") and not active.gaps:
            resolved.add(stage.id)
        status[stage.id] = StageStatus(**stage.model_dump(), state=state, blocked_by=dependencies,
                                      review_revision=active.revision if active else None)
    return status


def _admit_review(stages, current, value):
    stage = _status(stages, current).get(value.stage_id)
    if stage is None or (stage.blocked_by and value.conclusion not in ("insufficient", "failed")):
        _invalid()


def _replace(stages, current, item):
    # Reassessing a prerequisite retires all its transitive dependents, even
    # if the new conclusion happens to have exactly the same wording.
    affected = {item.stage_id}
    for stage in stages:
        if affected.intersection(stage.depends_on):
            affected.add(stage.id)
    for key in affected:
        current.pop(key, None)
    current[item.stage_id] = item


def _timeline(reviews):
    """Index citations, not events. Missing dates sort last and are never inferred.

    Source counts cover the whole history, with the historical subset explicit.
    A changed annotation for the exact same range is visible on both entries.
    """
    index, instants, sources = [], {}, {}
    for review in reviews:
        for number, item in enumerate(review.evidence):
            key = (item.association_id, item.association_revision, item.sha256, item.start, item.end)
            times = instants.setdefault(key, set())
            timestamp = None
            if item.occurred_at is not None:
                dt, ns = instant_utc(item.occurred_at)
                timestamp = f"{dt.isoformat()[:19]}.{ns:09d}Z"
                times.add(timestamp)
            source = sources.setdefault(item.association_id, dict.fromkeys(
                ("supporting", "contradictory", "historical", "missing_time"), 0))
            source[item.role] += 1
            source["historical"] += review.historical
            source["missing_time"] += timestamp is None
            index.append((key, TimelineItem(stage_id=review.stage_id, review_revision=review.revision,
                                            evidence_index=number, association_id=item.association_id,
                                            role=item.role, occurred_at_utc=timestamp, time_conflict=False,
                                            historical=review.historical)))
    timeline = [item.model_copy(update={"time_conflict": len(instants[key]) > 1}) for key, item in index]
    timeline.sort(key=lambda item: (item.occurred_at_utc is None, item.occurred_at_utc or "",
                                    item.review_revision, item.evidence_index))
    return timeline, [SourceCounts(association_id=key, **counts) for key, counts in sources.items()]


def _history(log, entries, inputs):
    if not entries or entries[0][0]["kind"] != "scenario":
        unavailable()
    root = entries[0][0]
    definitions, reviews, current = [], [], {}
    size = 0
    prior = None
    for number, (row, body) in enumerate(entries, start=1):
        if (row["case_id"] != log.case_id or row["owner_id"] != log.owner
                or row["series_id"] != root["id"] or row["revision"] != number
                or row["parent_id"] != prior):
            corrupt()
        prior = row["id"]
        raw = encoded(body)
        size += len(raw)
        if size > _MAX_HISTORY_BYTES:
            capacity()
        if row["kind"] == ("scenario" if number == 1 else "scenario_revision"):
            saved = SavedDefinition.model_validate_json(raw)
            definition = saved.definition
            checked, changed = inputs.definition(definition, saved.reason, row["created_at"])
            if (checked.model_dump(mode="json") != body or row["title"] != definition.title
                    or (number == 1) != (saved.reason is None)):
                corrupt()
            current.clear()
            definitions.append(DefinitionHistory(**saved.model_dump(), revision=number, created_at=row["created_at"],
                                                 author="Owner", historical=True))
        elif number > 1 and row["kind"] == "scenario_review":
            saved = SavedReview.model_validate_json(raw)
            value = saved.review
            if (saved.definition_revision != definitions[-1].revision or value.expected_revision != number - 1
                    or row["title"] != definition.title):
                corrupt()
            _admit_review(definition.stages, current, value)
            checked = inputs.review(value, saved.definition_revision)
            if checked.model_dump(mode="json") != body:
                corrupt()
            item = ReviewHistory(**value.model_dump(), revision=number, created_at=row["created_at"],
                                 definition_revision=saved.definition_revision,
                                 evidence_sha256=saved.evidence_sha256, correlations=saved.correlations,
                                 author="Owner", historical=True)
            reviews.append(item)
            _replace(definition.stages, current, item)
        else:
            corrupt()
    if changed:
        current.clear()
    else:
        definitions[-1] = definitions[-1].model_copy(update={"historical": False})
    active = {item.revision for item in current.values()}
    reviews = [item.model_copy(update={"historical": item.revision not in active}) for item in reviews]
    timeline, sources = _timeline(reviews)
    scenario = Scenario(**definition.model_dump(exclude={"stages"}), id=root["id"], case_id=log.case_id,
                        created_at=root["created_at"], revision=len(entries), digest=entries[-1][0]["digest"],
                        definition_revision=definitions[-1].revision, stale=changed, history=definitions,
                        stages=list(_status(definition.stages, current).values()), reviews=reviews,
                        timeline=timeline, source_counts=sources,
                        failure_count=sum(item.conclusion == "failed" for item in reviews))
    return scenario, current


def _verified(log, entries, inputs):
    try:
        return _history(log, entries, inputs)
    except (ValueError, TypeError, KeyError, IndexError, OverflowError, RecursionError):
        pass
    corrupt()


def validate_history(log, entries) -> Scenario:
    """Validate one ordered [(row, decoded_body), ...] series inside the owning Log."""
    return _verified(log, entries, _Inputs(log))[0]


def detail(log, scenario_id: UUID) -> Scenario:
    return validate_history(log, log.series(scenario_id))


def overview(log) -> ScenarioList:
    # Latest row per series, including a title changed by a later definition.
    rows = log.conn.execute(text("""SELECT DISTINCT ON (series_id) * FROM defense_entries
        WHERE case_id=:case AND owner_id=:owner AND kind IN ('scenario','scenario_revision','scenario_review')
        ORDER BY series_id,revision DESC LIMIT 512"""), {"case": log.case_id, "owner": log.owner}).mappings()
    summaries = []
    for row in rows:
        decode(row)
        summaries.append(Summary(id=row["series_id"], title=row["title"], created_at=row["created_at"],
                                 revision=row["revision"], digest=row["digest"]))
    summaries.sort(key=lambda item: (item.created_at, item.id), reverse=True)
    return ScenarioList(case_id=log.case_id, scenarios=summaries)


def _save(log, key, value, scenario_id, action):
    wire = value.model_dump(mode="json")
    args, old = log.operation(action, key, [str(scenario_id), wire])
    if old:
        if old["state"] != "committed":
            stale()
        row, _ = log.read(old["entry_id"], action)
        return detail(log, row["series_id"])
    inputs = _Inputs(log)
    previous = None
    if scenario_id is None:
        if value.expected_case_revision != log.case_revision:
            stale()
    else:
        entries = log.series(scenario_id)
        record, current = _verified(log, entries, inputs)
        if record.revision != value.expected_revision:
            stale()
        previous = entries[-1][0]
    if action == "scenario_review":
        if record.stale:
            stale()
        stages = record.history[-1].definition.stages
        _admit_review(stages, current, value)
        title = record.title
        saved = inputs.review(value, record.definition_revision)
    else:
        definition = Definition.model_validate(value.model_dump(include=set(Definition.model_fields)))
        title = definition.title
        reason = value.reason if scenario_id is not None else None
        saved, changed = inputs.definition(definition, reason)
        if changed:
            stale()
    entry = log.append(action, title, saved.model_dump(mode="json"), previous=previous)
    series = scenario_id or entry
    log.finish(args, entry, {"scenario": str(series), "entry": str(entry)})
    # Revalidate before the caller commits. Any capacity or custody error
    # aborts the transaction, including its operation and event rows.
    return _verified(log, log.series(series), inputs)[0]


def start(log, key: str, request: Start) -> Scenario:
    return _save(log, key, request, None, "scenario")


def revise(log, key: str, scenario_id: UUID, request: Revise) -> Scenario:
    return _save(log, key, request, scenario_id, "scenario_revision")


def review(log, key: str, scenario_id: UUID, request: Review) -> Scenario:
    return _save(log, key, request, scenario_id, "scenario_review")

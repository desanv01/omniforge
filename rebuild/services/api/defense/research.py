"""Case-bound sealed previews. Never turn an analysis or a proposal into a saved rule."""
from typing import Annotated, Literal
from uuid import UUID

from pydantic import Field, field_validator, model_validator
from sqlalchemy import text

from . import analysis, library, library_evidence
from .contracts import Count, Hash, Locator, Origin, Revision, Strict
from .engine_inputs import EngineError, digest, encoded
from .library_models import ProfileSpec, Query
from .library_refs import Pin
from .store import stale


class Inspect(Strict):
    expected_case_revision: Revision
    profile: ProfileSpec
    query: Query = Field(default_factory=Query)
    observed_at: str | None = Field(default=None, max_length=35)


class UnknownRequest(Strict):
    expected_case_revision: Revision
    preview: Inspect | None = None
    replay: Pin | None = None
    result_sha256: Hash
    page: int = Field(ge=1, le=10)

    @model_validator(mode="after")
    def one_source(self):
        if ((self.preview is None) == (self.replay is None)
                or self.preview and self.preview.expected_case_revision != self.expected_case_revision):
            raise ValueError("Choose the original preview or one saved filter replay")
        return self


class UnknownRow(Locator):
    event_id: str = Field(pattern="^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
    missing: list[Annotated[str, Field(min_length=1, max_length=128)]] = Field(min_length=1, max_length=12)


class UnknownPage(Strict):
    case_id: UUID
    case_revision: Revision
    origin: Origin
    replay: Pin | None
    result_sha256: Hash
    page: int = Field(ge=1, le=10)
    total: Count
    rows: list[UnknownRow] = Field(max_length=100)


class Suggest(Strict):
    expected_case_revision: Revision
    dataset: Pin
    baseline: Pin
    fields: list[Annotated[str, Field(min_length=1, max_length=128)]] = Field(min_length=1, max_length=8)


class Numeric(Strict):
    expected_case_revision: Revision
    origin: Origin
    ingested_at: str = Field(min_length=20, max_length=35)
    rule_source: str = Field(min_length=1, max_length=65536)
    owner_supplied_rule: Literal[True]

    @field_validator("owner_supplied_rule", mode="before")
    @classmethod
    def require_confirmation(cls, value):
        if value is not True:
            raise ValueError("Explicit confirmation required")
        return value


def _capture(log, request):
    if request.expected_case_revision != log.case_revision:
        stale()
    if isinstance(request, Inspect):
        return library_evidence.capture(log, request.profile), None
    if isinstance(request, Numeric):
        if request.owner_supplied_rule is not True:
            raise EngineError("owner_rule_required")
        return log.origin(request.origin), None
    dataset = library.detail(log, request.dataset.id)
    baseline = library.detail(log, request.baseline.id)
    if (dataset.pin() != request.dataset or baseline.pin() != request.baseline
            or dataset.spec.kind != "dataset" or baseline.spec.kind != "rule"
            or dataset.stale_profile or baseline.stale_profile
            or dataset.spec.profile != baseline.spec.profile):
        stale()
    if not dataset.spec.tuning:
        raise EngineError("separate_tuning_required")
    profile = library.detail(log, dataset.spec.profile.id)
    if profile.pin() != dataset.spec.profile:
        stale()
    # Reviewed data remains usable for reproducibility, but cannot be
    # presented to tuning as a fresh evaluation cohort.
    if log.conn.execute(text("""SELECT EXISTS(SELECT 1 FROM defense_exposures
        WHERE case_id=:case AND sha256=:source)"""),
            {"case": log.case_id, "source": profile.spec.origin.sha256}).scalar_one():
        raise EngineError("fresh_evaluation_required", 409)
    data = library_evidence.capture(log, profile.spec, dataset.spec.tuning)
    library_evidence.validate_binding(baseline, data, require_current_evaluator=True)
    return data, baseline.spec.rule


def inspect(session, key, request):
    action = {Inspect: "source_preview", Numeric: "numeric_preview", Suggest: "rule_suggestion"}[type(request)]
    pin = request.model_dump(mode="json")
    with session.transaction(write=True) as log:
        log.operation(action, key, pin)
        data, rule = _capture(log, request)

    if isinstance(request, Inspect):
        result = analysis.preview(data.original, options=data.options, query=request.query.model_dump(exclude_none=True),
                                  observed_at=request.observed_at)
    elif isinstance(request, Numeric):
        result = analysis.numeric_preview(data, request.rule_source.encode(), ingested_at=request.ingested_at)
    else:
        result = analysis.suggest(data.original, rule.model_dump(), options=data.options,
                                  tuning=data.tuning, fields=request.fields)
    scope = {"digest": digest(result)}
    with session.transaction(write=True) as log:
        args, old = log.operation(action, key, pin)
        if _capture(log, request) != (data, rule):
            stale()
        if old:
            if old["state"] != "previewed" or bytes(old["scope"]) != encoded(scope):
                stale()
        else:
            if isinstance(request, Numeric):
                log.reveal(request.origin.sha256, action)
            elif isinstance(request, Suggest):
                log.reveal(result["tuning_sha256"], action)
            else:
                log.reveal(request.profile.origin.sha256, action)
            log.finish(args, None, scope, phase="previewed")
    return result


def _unknown_capture(log, request):
    if request.expected_case_revision != log.case_revision:
        stale()
    if request.preview:
        data, _ = _capture(log, request.preview)
        query, observed, receipt = request.preview.query, request.preview.observed_at, None
    else:
        data, query, receipt = library.replay_capture(log, request.replay)
        observed = None
    if not library._reviewed(log, data.profile.origin.sha256):
        stale()
    return data, query, observed, receipt


def unknowns(session, key, request: UnknownRequest) -> UnknownPage:
    """Resolve one independent page only after reproducing the exact authorized preview."""
    payload = request.model_dump(mode="json")
    if request.preview:
        action = "source_preview"
        wire = request.preview.model_dump(mode="json")
        scope = None  # The original result digest includes the complete authorized preview.
    else:
        action = "library_replay"
        wire = [str(request.replay.id), {"expected_revision": request.replay.revision}]
        scope = {"item": str(request.replay.id), "result_sha256": request.result_sha256}
    with session.transaction(write=True) as log:
        log.operation("analysis_unknowns", key, payload)
        library.require_preview(log, action, wire, scope)
        captured = _unknown_capture(log, request)
    data, query, observed, receipt = captured
    result, rows = analysis.unknowns(data.original, options=data.options, query=query.model_dump(exclude_none=True),
                                    observed_at=observed, result_sha256=request.result_sha256,
                                    expected_receipt=receipt)
    if scope is None:
        scope = {"digest": digest(result)}
    start = (request.page - 1) * 100
    with session.transaction(write=True) as log:
        args, old = log.operation("analysis_unknowns", key, payload)
        if _unknown_capture(log, request) != captured:
            stale()
        library.require_preview(log, action, wire, scope)
        if start and start >= len(rows):
            raise EngineError("invalid_page")
        page = UnknownPage(case_id=log.case_id, case_revision=log.case_revision, origin=data.profile.origin,
                           replay=request.replay, result_sha256=request.result_sha256, page=request.page,
                           total=len(rows), rows=rows[start:start + 100])
        page_scope = {"digest": digest(page.model_dump(mode="json"))}
        if old:
            if old["state"] != "previewed" or bytes(old["scope"]) != encoded(page_scope):
                stale()
        else:
            log.finish(args, None, page_scope, phase="previewed")
        return page

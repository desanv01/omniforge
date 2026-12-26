"""Case-bound sealed previews. Never turn an analysis or a proposal into a saved rule."""
from typing import Annotated, Literal

from pydantic import Field, field_validator
from sqlalchemy import text

from . import analysis, library, library_evidence
from .contracts import Origin, Revision, Strict
from .engine_inputs import EngineError, digest, encoded
from .library_models import ProfileSpec, Query
from .library_refs import Pin
from .store import stale


class Inspect(Strict):
    expected_case_revision: Revision
    profile: ProfileSpec
    query: Query = Field(default_factory=Query)
    observed_at: str | None = Field(default=None, max_length=35)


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

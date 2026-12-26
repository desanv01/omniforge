"""Run a fixed optional cross-check only for a previously reviewed case preview."""

from pathlib import Path
import sys
from typing import Literal
from uuid import UUID

from pydantic import Field
from sqlalchemy import text

from . import aggregate, analysis, research, sigma_preview
from .contracts import Hash, Strict
from .engine_inputs import digest, encoded
from .store import corrupt, stale
from .tool_host import Host, ToolError


class AggregateCheck(Strict):
    preview: research.Inspect
    result_sha256: Hash


class SigmaCheck(Strict):
    preview: research.Numeric
    result_sha256: Hash


class Receipt(Strict):
    operation_id: UUID
    engine: Literal["aggregate", "sigma"]
    result_sha256: Hash
    state: Literal["verified", "unavailable", "unknown"]
    settled: bool
    reason: str | None = Field(default=None, max_length=48)
    verification: dict | None = None


def local_host():
    # The dedicated optional environment is fixed relative to this installation.
    # No executable, directory, module, SQL or pipeline from the request.
    root = Path(__file__).resolve().parents[3] / "infra" / "defense-tooling" / ".venv"
    return Host(root, Path(sys._base_executable).resolve(strict=True))


def _prepare(request, data):
    check = request.preview
    if isinstance(check, research.Numeric):
        try:
            rule = check.rule_source.encode()
            result = analysis.numeric_preview(data, rule, ingested_at=check.ingested_at)
            wire = sigma_preview.request_bytes(data, rule, ingested_at=check.ingested_at,
                                               expected_result_sha256=request.result_sha256)
            return wire, digest(result)
        except sigma_preview.SigmaPreviewError:
            pass
        stale()
    query = check.query.model_dump(exclude_none=True)
    args = dict(options=data.options, query=query, observed_at=check.observed_at)
    result = analysis.preview(data.original, **args)
    if result["receipt"]["result_sha256"] != request.result_sha256:
        stale()
    rows = analysis.reference_projection(data.original, **args, expected_receipt=result["receipt"])
    try:
        return aggregate.request_bytes(rows, reference_sha256=result["reference_sha256"]), digest(result)
    except aggregate.AggregateError:
        pass
    stale()


def _existing(row, engine, pin, wire):
    if row["state"] == "running":
        return Receipt(operation_id=row["id"], engine=engine, result_sha256=pin,
                       state="unknown", settled=False, reason="check_in_progress_or_interrupted")
    try:
        raw = bytes(row["scope"])
        saved = Receipt.model_validate_json(raw)
        if (row["state"] != "committed" or saved.operation_id != row["id"]
                or saved.result_sha256 != pin or saved.engine != engine
                or raw != encoded(saved.model_dump(mode="json"))):
            corrupt()
        if saved.state == "verified":
            if not saved.settled or saved.reason or not saved.verification:
                corrupt()
            tool = aggregate if engine == "aggregate" else sigma_preview
            tool.verify_output(wire, encoded(saved.verification) + b"\n")
        elif saved.verification is not None:
            corrupt()
        return saved
    except (ValueError, TypeError, KeyError, RecursionError):
        pass
    corrupt()


def verify(session, key, request, *, host_factory=local_host, connected=lambda: True):
    engine = "aggregate" if isinstance(request, AggregateCheck) else "sigma"
    action, payload = "check_" + engine, request.model_dump(mode="json")
    with session.transaction(write=True) as log:
        data, _ = research._capture(log, request.preview)
    wire, preview_digest = _prepare(request, data)
    prior_action = "source_preview" if engine == "aggregate" else "numeric_preview"
    origin = request.preview.profile.origin if engine == "aggregate" else request.preview.origin
    with session.transaction(write=True) as log:
        args, old = log.operation(action, key, payload)
        if research._capture(log, request.preview)[0] != data:
            stale()
        if old:
            return _existing(old, engine, request.result_sha256, wire)
        # A guessed digest is insufficient. Require the same owner's earlier
        # preview of the exact request in this case, including all options.
        seen = log.conn.execute(text("""SELECT EXISTS(SELECT 1 FROM defense_operations
            WHERE case_id=:case AND owner_id=:owner AND action=:action AND request_digest=:request
            AND state='previewed' AND scope=:scope)"""),
            {"case": log.case_id, "owner": log.owner, "action": prior_action,
             "request": digest([prior_action, payload["preview"]]),
             "scope": encoded({"digest": preview_digest})}).scalar_one()
        if not seen:
            stale()
        # Persist before dispatch. A crash cannot automatically replay the child.
        log.reveal(origin.sha256, action)
        operation = log.finish(args, None, {"result_sha256": request.result_sha256}, phase="running")

    def current():
        if connected() is not True:
            return False
        with session.transaction(write=True) as log:
            return log.case_revision == request.preview.expected_case_revision

    try:
        if not current():
            raise ToolError("tool_canceled")
        receipt = host_factory().run(engine, wire, current=current)
        outcome = Receipt(operation_id=operation, engine=engine, result_sha256=request.result_sha256,
                          state="verified", verification=receipt, settled=True)
    except ToolError as failure:
        outcome = Receipt(operation_id=operation, engine=engine, result_sha256=request.result_sha256,
                          state="unavailable" if failure.settled else "unknown",
                          reason=failure.code, settled=failure.settled)
    with session.transaction(write=True) as log:
        if research._capture(log, request.preview)[0] != data:
            stale()
        _, old = log.operation(action, key, payload)
        if not old or old["id"] != operation or old["state"] != "running":
            stale()
        saved = encoded(outcome.model_dump(mode="json"))
        changed = log.conn.execute(text("""UPDATE defense_operations SET scope=:scope, state='committed',
                generation=2, updated_at=clock_timestamp() WHERE id=:id AND generation=1 AND state='running'"""),
                {"scope": saved, "id": operation})
        if changed.rowcount != 1:
            stale()
        log.conn.execute(text("""INSERT INTO defense_events(operation_id,sequence,phase)
                VALUES (:id,2,:phase)"""), {"id": operation, "phase": outcome.state})
        return _existing({**old, "scope": saved, "state": "committed"}, engine, request.result_sha256, wire)

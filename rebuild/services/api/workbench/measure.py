"""Request-local, inclusive Workbench timings. No SQL or input values leave the process."""
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from time import perf_counter

from sqlalchemy import event
from starlette.concurrency import run_in_threadpool


# Only static labels may be reflected in a response. Durations can overlap.
_PHASES = frozenset("""
    checkout workspace workspace_final workspace_queue owner_final storage
    health_queue health_db health_folders free_space proof history_queue history
    history_connect history_query status_queue status_projection
    metadata range_grant range_file range_digest range_final exposure
    sql_scope sql_principal sql_schema sql_grant sql_exposure sql_other
""".split())


@dataclass
class Timing:
    start: float
    principal: float = 0
    admitted: float = 0
    owner: float = 0
    sql: float = 0
    statements: int = 0
    projection: float | None = None
    phases: dict[str, float] = field(default_factory=dict)

    def add(self, name, elapsed):
        if name in _PHASES:
            self.phases[name] = self.phases.get(name, 0) + elapsed

    def header(self):
        metrics = {"core": perf_counter() - self.start, "sql": self.sql}
        if self.principal:
            metrics["dispatch"] = self.principal - self.start
        if self.admitted:
            metrics.update(admission=self.admitted - self.principal, owner=self.owner)
        if self.projection is not None:
            metrics["projection"] = self.projection
        metrics.update(self.phases)
        return ", ".join(f"{key};dur={max(0, duration) * 1000:.2f}" for key, duration in metrics.items()) + (
            f', queries;desc="{self.statements}"')


current = ContextVar("workbench_timing", default=None)


@contextmanager
def phase(name):
    timing = current.get()
    if timing is None:
        yield
        return
    started = perf_counter()
    try:
        yield
    finally:
        timing.add(name, perf_counter() - started)


async def scheduled(label, function, *args):
    """Measure actual thread pool wait, excluding the work itself."""
    queued = perf_counter()

    def run():
        timing = current.get()
        if timing is not None:
            timing.add(label, perf_counter() - queued)
        return function(*args)

    return await run_in_threadpool(run)


def checkout(engine):
    with phase("checkout"):
        return engine.connect()


def _statement_class(statement):
    if "workbench_spaces" in statement:
        return "sql_scope"
    if "case_grants" in statement:
        return "sql_grant"
    if "principals" in statement:
        return "sql_principal"
    if "alembic_version" in statement:
        return "sql_schema"
    if "defense_exposures" in statement:
        return "sql_exposure"
    return "sql_other"


def observe(engine):
    def before(conn, cursor, statement, parameters, context, many):
        if current.get() is not None:
            context._omniforge_start = perf_counter()

    def after(conn, cursor, statement, parameters, context, many):
        timing = current.get()
        start = getattr(context, "_omniforge_start", None)
        if timing is not None and start is not None:
            timing.statements += 1
            elapsed = perf_counter() - start
            timing.sql += elapsed
            timing.add(_statement_class(statement), elapsed)

    event.listen(engine, "before_cursor_execute", before)
    event.listen(engine, "after_cursor_execute", after)

    def remove():
        event.remove(engine, "before_cursor_execute", before)
        event.remove(engine, "after_cursor_execute", after)

    return remove

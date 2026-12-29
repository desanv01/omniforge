"""Request-local durations for successful local Workbench reads. No SQL or input values."""
from contextvars import ContextVar
from dataclasses import dataclass
from time import perf_counter

from sqlalchemy import event


@dataclass
class Timing:
    start: float
    principal: float = 0
    admitted: float = 0
    owner: float = 0
    sql: float = 0
    statements: int = 0
    projection: float = 0

    def header(self):
        metrics = {"core": perf_counter() - self.start, "dispatch": self.principal - self.start,
                   "admission": self.admitted - self.principal, "owner": self.owner,
                   "sql": self.sql, "projection": self.projection}
        return ", ".join(f"{key};dur={max(0, duration) * 1000:.2f}" for key, duration in metrics.items()) + (
            f', queries;desc="{self.statements}"')


current = ContextVar("workbench_timing", default=None)


def observe(engine):
    def before(conn, cursor, statement, parameters, context, many):
        if current.get() is not None:
            context._omniforge_start = perf_counter()

    def after(conn, cursor, statement, parameters, context, many):
        timing = current.get()
        start = getattr(context, "_omniforge_start", None)
        if timing is not None and start is not None:
            timing.statements += 1
            timing.sql += perf_counter() - start

    event.listen(engine, "before_cursor_execute", before)
    event.listen(engine, "after_cursor_execute", after)

    def remove():
        event.remove(engine, "before_cursor_execute", before)
        event.remove(engine, "after_cursor_execute", after)

    return remove

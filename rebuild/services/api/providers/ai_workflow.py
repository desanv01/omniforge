"""Two explicit local sequencers over the same application-owned worker steps.

Callbacks own the journal, lease, approval, spend and result validation. Neither
sequencer persists state, catches step failures or replays an interrupted step.
The caller owns cleanup and decides whether a fresh claim is safe on restart.

The isolated project has no locked LangGraph runtime. The opt-in graphlib
adapter exercises dependency-driven scheduling with the standard library and
no extra authority or checkpoint store. Direct remains the default for this
linear workflow. Selecting an unavailable adapter fails before any claim.
"""
from collections.abc import Callable
from graphlib import TopologicalSorter
import inspect


def run_workflow(steps: tuple[Callable[[], None], ...], *, adapter: str = "direct") -> None:
    if type(adapter) is not str or adapter not in ("direct", "graphlib"):
        raise ValueError("unsupported_workflow_adapter")
    if type(steps) is not tuple or len(steps) != 4:
        raise ValueError("invalid_workflow_steps")
    for step in steps:
        if not callable(step) or any(check(target)
                for target in (step, step.__call__)
                for check in (inspect.iscoroutinefunction, inspect.isasyncgenfunction,
                              inspect.isgeneratorfunction)):
            raise ValueError("invalid_workflow_steps")

    if adapter == "direct":
        ordered = steps
    else:
        tasks = dict(zip(("claim", "dispatch", "perform", "settle"), steps, strict=True))
        graph = TopologicalSorter({
            "settle": ("perform",),
            "perform": ("dispatch",),
            "dispatch": ("claim",),
            "claim": (),
        })
        ordered = (tasks[stage] for stage in graph.static_order())
    for run in ordered:
        result = run()
        if inspect.isawaitable(result) or inspect.isgenerator(result) or inspect.isasyncgen(result):
            if inspect.iscoroutine(result) or inspect.isgenerator(result):
                result.close()
            raise ValueError("asynchronous_workflow_step")

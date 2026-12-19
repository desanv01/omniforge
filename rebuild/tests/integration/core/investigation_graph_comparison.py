"""Optional synthetic comparison, never imported by an installed application.

Use a separately qualified langgraph 1.2.25 environment, without telemetry
or credentials. No saver, model client, tools, application data in graph state,
external scheduler, retry policy or durable graph authority.
"""
from importlib.metadata import version
from statistics import median
from time import perf_counter_ns
from typing import TypedDict

from services.api.providers.ai_workflow import run_workflow


class Progress(TypedDict):
    ordinal: int


def comparison(steps, *, adapter):
    if adapter != "trial" or version("langgraph") != "1.2.25" or len(steps) != 4:
        raise ValueError("comparison_requires_qualified_profile")
    from langgraph.graph import END, START, StateGraph
    seen = []

    def node(index):
        def advance(state: Progress):
            if state != {"ordinal": index} or len(seen) != index:
                raise ValueError("invalid_trial_transition")
            seen.append(index)
            steps[index]()
            return {"ordinal": index + 1}
        return advance

    graph = StateGraph(Progress)
    previous = START
    for index, name in enumerate(("claim", "dispatch", "perform", "settle")):
        graph.add_node(name, node(index))
        graph.add_edge(previous, name)
        previous = name
    graph.add_edge(previous, END)
    observed = graph.compile(checkpointer=False).invoke({"ordinal": 0},
                    config={"recursion_limit": 8, "max_concurrency": 1, "callbacks": []})
    if observed != {"ordinal": 4} or len(seen) != 4:
        raise AssertionError("incomplete_trial")


def measure():
    for name in ("direct", "graphlib", "trial"):
        run = comparison if name == "trial" else run_workflow
        samples = []
        for stop in (0, 1, 2, 3, *([4] * 30)):
            visits = []

            def stage(index):
                def call():
                    visits.append(index)
                    if index == stop:
                        raise InterruptedError("injected")
                return call

            steps = tuple(stage(i) for i in range(4))
            start = perf_counter_ns()
            try:
                run(steps, adapter=name)
            except InterruptedError:
                if stop == 4:
                    raise
            else:
                if stop != 4:
                    raise AssertionError("swallowed interruption")
                samples.append((perf_counter_ns() - start) / 1000)
            if visits != list(range(min(stop + 1, 4))):
                raise AssertionError("skipped or repeated step")
        print(name, "microseconds median/p95/max",
              [round(v, 2) for v in (median(samples), sorted(samples)[28], max(samples))], flush=True)

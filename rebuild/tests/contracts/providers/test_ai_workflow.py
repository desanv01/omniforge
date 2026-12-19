"""Offline equivalence and timing of the four-step application contract."""
from dataclasses import dataclass, field
from statistics import median
from time import perf_counter_ns
import unittest

from services.api.providers.ai_workflow import run_workflow


ADAPTERS = ("direct", "graphlib")
STAGES = ("claim", "dispatch", "perform", "settle")


@dataclass
class Journal:
    """In-memory application double. Sequencers cannot edit its decisions."""

    approved: bool = True
    claimed: bool = False
    reservation: int = 0
    sends: int = 0
    usage: int = 0
    published: bool = False
    calls: list[str] = field(default_factory=list)

    def steps(self, interrupt=None):
        def observed(stage):
            self.calls.append(stage)
            if interrupt == stage:
                raise InterruptedError(stage)

        def claim():
            if self.claimed:
                raise PermissionError("reconcile_existing_claim")
            self.claimed = True
            observed("claim")

        def dispatch():
            if not self.claimed or not self.approved:
                raise PermissionError("approval_required")
            self.approved = False
            self.reservation = 100
            observed("dispatch")

        def perform():
            if self.reservation != 100 or self.sends:
                raise PermissionError("dispatch_required")
            self.sends += 1
            observed("perform")

        def settle():
            if self.sends != 1 or self.published:
                raise PermissionError("invalid_settlement")
            self.usage = 75
            self.reservation = 0
            self.published = True
            observed("settle")

        return claim, dispatch, perform, settle


def benchmark(samples=30, runs=100):
    """Alternating batches, fresh synthetic journal per run, no external I/O."""
    timings = {name: [] for name in ADAPTERS}
    for sample in range(samples):
        for name in ADAPTERS[::1 if sample % 2 else -1]:
            start = perf_counter_ns()
            totals = [0, 0, 0]
            for _ in range(runs):
                journal = Journal()
                run_workflow(journal.steps(), adapter=name)
                totals[0] += journal.sends
                totals[1] += journal.usage
                totals[2] += journal.published
            timings[name].append((perf_counter_ns() - start) / runs)
            if totals != [runs, 75 * runs, runs]:
                raise AssertionError("different_synthetic_result")
    return {name: round(median(batch)) for name, batch in timings.items()}


class WorkflowTests(unittest.TestCase):
    def test_order_accounting_and_default(self):
        default = Journal()
        self.assertIsNone(run_workflow(default.steps()))
        self.assertEqual(default.calls, list(STAGES))
        self.assertEqual((default.sends, default.usage, default.reservation, default.published),
                         (1, 75, 0, True))
        for name in ADAPTERS:
            journal = Journal()
            self.assertIsNone(run_workflow(journal.steps(), adapter=name))
            self.assertEqual(journal, default)

    def test_interruption_after_every_step_no_automatic_resume_or_duplicate_spend(self):
        for index, stage in enumerate(STAGES):
            journals = []
            for name in ADAPTERS:
                journal = Journal()
                with self.assertRaisesRegex(InterruptedError, stage):
                    run_workflow(journal.steps(stage), adapter=name)
                self.assertEqual(journal.calls, list(STAGES[:index + 1]))
                self.assertEqual(journal.sends, int(index >= 2))
                self.assertEqual(journal.reservation, 100 if index in (1, 2) else 0)
                self.assertEqual(journal.usage, 75 if index == 3 else 0)
                self.assertEqual(journal.published, index == 3)
                # Simulate a new worker on the other adapter with the same
                # externally retained claim. The app blocks every unsafe retry.
                other = ADAPTERS[1 - ADAPTERS.index(name)]
                with self.assertRaisesRegex(PermissionError, "reconcile_existing_claim"):
                    run_workflow(journal.steps(), adapter=other)
                self.assertEqual(journal.calls, list(STAGES[:index + 1]))
                journals.append(journal)
            self.assertEqual(*journals)

    def test_refused_approval_and_process_control_stop_before_next_stage(self):
        for name in ADAPTERS:
            journal = Journal(approved=False)
            with self.assertRaisesRegex(PermissionError, "approval_required"):
                run_workflow(journal.steps(), adapter=name)
            self.assertEqual((journal.calls, journal.sends), (["claim"], 0))
            signal = KeyboardInterrupt()

            def interrupted():
                raise signal

            with self.assertRaises(KeyboardInterrupt) as caught:
                run_workflow((interrupted, self.fail, self.fail, self.fail), adapter=name)
            self.assertIs(caught.exception, signal)

    def test_closed_adapter_and_callback_shape_before_claim(self):
        async def asynchronous():
            pass

        callbacks = (self.fail,) * 4
        for name in ("langgraph", "auto", "DIRECT", None, 1):
            with self.assertRaises(ValueError):
                run_workflow(callbacks, adapter=name)
        for name in ADAPTERS:
            for steps in (list(callbacks), callbacks[1:], callbacks + callbacks,
                          (*callbacks[:3], None), (*callbacks[:3], asynchronous)):
                with self.assertRaises(ValueError):
                    run_workflow(steps, adapter=name)
            with self.assertRaisesRegex(ValueError, "asynchronous_workflow_step"):
                run_workflow((lambda: asynchronous(), *callbacks[:3]), adapter=name)

    def test_synthetic_comparison(self):
        self.assertEqual(set(benchmark(samples=2, runs=10)), set(ADAPTERS))


if __name__ == "__main__":
    print("Median nanoseconds per synthetic run, 30 batches of 100", benchmark())

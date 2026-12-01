"""Synchronous fake-port evidence only; no daemon, runtime or child processes."""
from dataclasses import replace
import hashlib
import io
import unittest

from packages.contracts.capabilities.manifest import CapabilityManifest, FixtureLimits, IntegrityParameters
from services.worker.integrity_entry import evaluate_stream
from services.worker.integrity_fixture import IntegrityFixtureError
from services.worker.integrity_execution import (
    ENTRY, ExecutionOutcome, IsolationPolicy, PipeResult, RuntimeObservation, execute_integrity,
)


IMAGE = "sha256:" + "1" * 64
IDENTITY = "2" * 64


class Clock:
    value = 0.0
    def __call__(self): return self.value


class Port:
    def __init__(self, clock):
        self.clock, self.calls, self.deadlines = clock, [], []
        self.delay, self.failure, self.output, self.change = None, None, None, None
        self.cancel = False
        self.settled = True
        self.cpu_total_ns, self.memory_peak_bytes = 0, 1024

    def step(self, name, identity, deadline):
        self.calls.append((name, identity))
        self.deadlines.append((name, deadline))
        self.clock.value += 1.01 if self.delay == name else 0.001
        if self.failure == name: raise OSError("PRIVATE_SENTINEL")

    def allocate(self, invocation, deadline):
        self.invocation = invocation
        self.step("allocate", IDENTITY, deadline)
        return IDENTITY

    def inspect(self, identity, deadline):
        self.step("inspect", identity, deadline)
        value = RuntimeObservation(identity, self.invocation.image_id, self.invocation.policy,
                                   self.invocation.entry, self.invocation.working_directory,
                                   self.cpu_total_ns, self.memory_peak_bytes)
        return self.change(value) if self.change else value

    def attach(self, identity, out_limit, err_limit, deadline):
        self.limits = out_limit, err_limit
        self.step("attach", identity, deadline)

    def start(self, identity, deadline): self.step("start", identity, deadline)

    def send(self, identity, wire, deadline):
        self.step("send", identity, deadline)
        self.wire = wire
        self.receipt = evaluate_stream(io.BytesIO(wire))

    def wait(self, identity, deadline):
        self.step("wait", identity, deadline)
        return 0

    def collect(self, identity, out_limit, err_limit, deadline):
        self.step("collect", identity, deadline)
        return self.output or PipeResult(self.receipt, b"")

    def settle(self, identity, deadline):
        self.step("settle", identity, deadline)
        return self.settled


class ControllerProof(unittest.TestCase):
    def manifest(self, content=b"\x00\xffsynthetic"):
        return CapabilityManifest(IntegrityParameters(hashlib.sha256(content).hexdigest(), len(content)),
                                  FixtureLimits(1048576, 4096, 1000, 1000, 16777216))

    def run_port(self, port, manifest=None, content=b"\x00\xffsynthetic", image=IMAGE):
        return execute_integrity(image, manifest or self.manifest(), content, port,
                                 clock=port.clock, cancelled=lambda: port.cancel)

    def test_fixed_profile_wire_identity_and_exact_receipt(self):
        port = Port(Clock())
        result = self.run_port(port)
        self.assertIs(type(result), ExecutionOutcome)
        self.assertEqual((result.code, result.cleanup_resolved), ("ok", True))
        self.assertEqual(result.receipt, evaluate_stream(io.BytesIO(port.wire)))
        self.assertEqual(port.invocation.entry, ENTRY)
        self.assertEqual(port.invocation.policy, IsolationPolicy(16777216))
        self.assertEqual(port.limits, (4096, 256))
        self.assertEqual([name for name, _ in port.calls],
                         ["allocate", "inspect", "attach", "start", "send", "wait", "collect", "inspect", "settle"])
        self.assertTrue(all(identity == IDENTITY for _, identity in port.calls))
        execution = [deadline for name, deadline in port.deadlines if name not in ("allocate", "settle")]
        self.assertEqual(len(set(execution)), 1)
        self.assertLessEqual(execution[0] - 0.001, 1.0)
        self.assertEqual(port.deadlines[0], ("allocate", 1.0))
        self.assertGreater(port.deadlines[-1][1], execution[0])

    def test_empty_boundary_and_declared_mismatch(self):
        for content in (b"", b"a" * 1048576):
            port = Port(Clock())
            self.assertEqual(self.run_port(port, self.manifest(content), content).code, "ok")
        manifest = replace(self.manifest(), parameters=IntegrityParameters("0" * 64, 2))
        result = self.run_port(Port(Clock()), manifest)
        self.assertEqual(result.code, "ok")
        self.assertIn(b'"integrity_verdict":"mismatch"', result.receipt)

    def test_input_admission_before_allocation(self):
        for image, content in (("PRIVATE_SENTINEL", b""), (IMAGE, bytearray(b"x")),
                               (IMAGE, b"a" * 1048577)):
            port = Port(Clock())
            result = self.run_port(port, content=content, image=image)
            self.assertEqual(result, ExecutionOutcome("invalid_input", None, True))
            self.assertEqual(port.calls, [])
        manifest = self.manifest()
        object.__setattr__(manifest, "tool_id", "PRIVATE_SENTINEL")
        self.assertEqual(self.run_port(Port(Clock()), manifest).code, "invalid_input")

    def test_every_policy_observation_must_be_positive_and_exact(self):
        for key, value in (("network", "bridge"), ("binds", ("PRIVATE_SENTINEL",)),
                           ("user", "0"), ("read_only_root", 1), ("dropped_capabilities", ()),
                           ("no_new_privileges", False), ("pids_limit", 0), ("memory_bytes", 16777217),
                           ("cpu_quota_us", 200000), ("cpu_period_us", 200000),
                           ("environment", ("PRIVATE_SENTINEL",))):
            port = Port(Clock())
            port.change = lambda obs, key=key, value=value: replace(obs, policy=replace(obs.policy, **{key:value}))
            result = self.run_port(port)
            self.assertEqual(result, ExecutionOutcome("isolation_refused", None, True))
            self.assertNotIn("start", [name for name, _ in port.calls])
        for key, value in (("runtime_id", "3" * 64), ("image_id", "sha256:" + "3" * 64),
                           ("entry", ("PRIVATE_SENTINEL",)), ("working_directory", "/other"),
                           ("cpu_total_ns", True), ("memory_peak_bytes", -1)):
            port = Port(Clock())
            port.change = lambda obs, key=key, value=value: replace(obs, **{key:value})
            self.assertEqual(self.run_port(port).code, "isolation_refused")

    def test_absolute_deadline_not_restarted_and_late_allocation_is_settled(self):
        for phase in ("allocate", "inspect", "attach", "start", "send", "wait", "collect"):
            port = Port(Clock())
            port.delay = phase
            result = self.run_port(port)
            self.assertEqual(result, ExecutionOutcome("timeout", None, True))
            self.assertEqual(port.calls[-1], ("settle", IDENTITY))
        port = Port(Clock())
        original = port.step
        def cumulative(name, identity, deadline):
            original(name, identity, deadline)
            if name not in ("allocate", "settle"): port.clock.value += 0.24
        port.step = cumulative
        self.assertEqual(self.run_port(port).code, "timeout")
        self.assertNotIn("collect", [name for name, _ in port.calls])
        # A smaller declared wall limit also applies without changing the one-second ceiling.
        port = Port(Clock())
        manifest = self.manifest()
        manifest = replace(manifest, limits=replace(manifest.limits, wall_time_ms=1, cpu_time_ms=1))
        self.assertEqual(self.run_port(port, manifest).code, "timeout")

    def test_cancel_and_runtime_errors_settle_only_owned_identity(self):
        for phase in ("inspect", "attach", "start", "send", "wait", "collect"):
            port = Port(Clock())
            port.failure = phase
            self.assertEqual(self.run_port(port), ExecutionOutcome("runtime_error", None, True))
            self.assertEqual(port.calls[-1], ("settle", IDENTITY))
        port = Port(Clock())
        original = port.start
        def cancel(identity, deadline):
            original(identity, deadline)
            port.cancel = True
        port.start = cancel
        self.assertEqual(self.run_port(port), ExecutionOutcome("cancelled", None, True))
        self.assertNotIn("send", [name for name, _ in port.calls])

    def test_exit_output_and_final_aggregate_observations(self):
        for result in (PipeResult(b"PRIVATE_SENTINEL", b""), PipeResult(b"x" * 4097, b""),
                       PipeResult(b"", b"PRIVATE_SENTINEL"), PipeResult(b"", b"", True)):
            port = Port(Clock())
            port.output = result
            self.assertEqual(self.run_port(port).code, "output_refused")
        port = Port(Clock())
        port.wait = lambda identity, deadline: 1
        self.assertEqual(self.run_port(port).code, "exit_refused")
        for field, value in (("cpu_total_ns", 1000000001), ("memory_peak_bytes", 16777217)):
            port = Port(Clock())
            original = port.wait
            def usage(identity, deadline, field=field, value=value):
                code = original(identity, deadline)
                setattr(port, field, value)
                return code
            port.wait = usage
            self.assertEqual(self.run_port(port).code, "isolation_refused")

    def test_cleanup_unresolved_is_independent_and_no_fallback(self):
        for change in ("settled", "delay", "failure"):
            port = Port(Clock())
            setattr(port, change, False if change == "settled" else "settle")
            result = self.run_port(port)
            self.assertEqual(result.code, "cleanup_unresolved")
            self.assertIsNone(result.receipt)
            self.assertFalse(result.cleanup_resolved)
        port = Port(Clock())
        port.failure, port.settled = "start", False
        self.assertEqual(self.run_port(port), ExecutionOutcome("runtime_error", None, False))
        port = Port(Clock())
        port.allocate = lambda invocation, deadline: "PRIVATE_SENTINEL"
        self.assertEqual(self.run_port(port), ExecutionOutcome("identity_unresolved", None, False))
        self.assertEqual(port.calls, [])

    def test_port_fixture_exception_is_not_local_admission(self):
        for phase in ("allocate", "attach", "wait"):
            port = Port(Clock())
            def broken(*args):
                raise IntegrityFixtureError("invalid_input")
            setattr(port, phase, broken)
            result = self.run_port(port)
            self.assertEqual(result.code, "runtime_error")
            self.assertIsNone(result.receipt)
            self.assertEqual(result.cleanup_resolved, phase != "allocate")
            self.assertEqual([name for name, _ in port.calls].count("settle"), phase != "allocate")

    def test_interrupted_known_identity_is_settled_in_finally(self):
        for phase in ("attach", "start", "wait"):
            port = Port(Clock())
            def interrupted(*args): raise KeyboardInterrupt()
            setattr(port, phase, interrupted)
            self.assertEqual(self.run_port(port), ExecutionOutcome("interrupted", None, True))
            self.assertEqual(port.calls[-1], ("settle", IDENTITY))
        port = Port(Clock())
        def system_exit(*args): raise SystemExit(7)
        port.start = system_exit
        with self.assertRaises(SystemExit): self.run_port(port)
        self.assertEqual(port.calls[-1], ("settle", IDENTITY))

    def test_refused_clock_still_attempts_bounded_owned_settlement(self):
        for fault in (float("nan"), -1.0, None, "raise"):
            port = Port(Clock())
            original_clock = port.clock
            failed = False
            def clock():
                if failed:
                    if fault == "raise": raise ValueError("PRIVATE_SENTINEL")
                    return fault
                return original_clock()
            original_start = port.start
            def start(identity, deadline):
                nonlocal failed
                original_start(identity, deadline)
                failed = True
            port.start = start
            result = execute_integrity(IMAGE, self.manifest(), b"\x00\xffsynthetic", port, clock=clock)
            self.assertEqual(result, ExecutionOutcome("clock_refused", None, False))
            self.assertEqual(port.calls[-1], ("settle", IDENTITY))
            cleanup_deadline = port.deadlines[-1][1]
            self.assertLessEqual(cleanup_deadline, original_clock.value + 1.0)
            self.assertGreater(cleanup_deadline, 0)

    def test_actual_resource_counters_cannot_decrease_or_be_unavailable(self):
        for field in ("cpu_total_ns", "memory_peak_bytes"):
            for final in (0, None):
                port = Port(Clock())
                port.cpu_total_ns, port.memory_peak_bytes = 1000, 1024
                original_wait = port.wait
                def wait(identity, deadline, field=field, final=final):
                    result = original_wait(identity, deadline)
                    setattr(port, field, final)
                    return result
                port.wait = wait
                self.assertEqual(self.run_port(port), ExecutionOutcome("isolation_refused", None, True))

    def test_cleanup_clock_interrupts_are_bounded_and_withhold_receipt(self):
        for interrupt_sample in (3, 4):
            port = Port(Clock())
            original_clock, original_inspect = port.clock, port.inspect
            inspections, after_final = 0, 0
            def inspect(identity, deadline):
                nonlocal inspections
                value = original_inspect(identity, deadline)
                inspections += 1
                return value
            def clock():
                nonlocal after_final
                if inspections == 2:
                    after_final += 1
                    # Samples: inspect return, final check, cleanup start, cleanup end.
                    if after_final == interrupt_sample: raise KeyboardInterrupt()
                return original_clock()
            port.inspect = inspect
            result = execute_integrity(IMAGE, self.manifest(), b"\x00\xffsynthetic", port, clock=clock)
            self.assertEqual(result, ExecutionOutcome("interrupted", None, False))
            self.assertEqual(port.calls[-1], ("settle", IDENTITY))
            self.assertEqual([name for name, _ in port.calls].count("settle"), 1)
            self.assertLessEqual(port.deadlines[-1][1], original_clock.value + 1.0)

    def test_settle_interrupt_preserves_primary_failure(self):
        for primary_failure in (False, True):
            port = Port(Clock())
            if primary_failure: port.failure = "start"
            original_settle = port.settle
            def settle(identity, deadline):
                original_settle(identity, deadline)
                raise KeyboardInterrupt()
            port.settle = settle
            result = self.run_port(port)
            self.assertEqual(result, ExecutionOutcome("runtime_error" if primary_failure else "interrupted",
                                                      None, False))
            self.assertEqual([name for name, _ in port.calls].count("settle"), 1)

    def test_cleanup_clock_failure_preserves_primary_error(self):
        port = Port(Clock())
        original_clock = port.clock
        failed = False
        def start(identity, deadline):
            nonlocal failed
            failed = True
            raise OSError("PRIVATE_SENTINEL")
        def clock():
            if failed: raise KeyboardInterrupt()
            return original_clock()
        port.start = start
        result = execute_integrity(IMAGE, self.manifest(), b"\x00\xffsynthetic", port, clock=clock)
        self.assertEqual(result, ExecutionOutcome("runtime_error", None, False))
        self.assertEqual(port.calls[-1], ("settle", IDENTITY))


if __name__ == "__main__":
    unittest.main()

"""Mock-only systemd contract. No WSL, systemd, cgroup or subprocess access."""
from dataclasses import replace
from pathlib import Path, PurePosixPath
import unittest
from unittest.mock import patch

from tests.integration.operations import paired_detection_systemd_owner as s


class Port:
    def __init__(self):
        self.calls = []
        self.released = self.finished = self.stopped = False
        self.park_error = self.release_error = self.stop_error = None
        self.mutate = lambda observation: observation
        self.result = s.BoundedOutput(b"synthetic stdout", b"", False, True)
        self.resistant = False

    def park(self, request):
        self.calls.append(("park", request.unit))
        self.request = request
        self.released = self.finished = self.stopped = False
        if self.park_error:
            raise self.park_error

    def observe(self, request):
        self.calls.append(("observe", request.unit))
        terminal = (self.finished or self.stopped) and not self.resistant
        return self.mutate(s.UnitObservation(
            request.unit, request.nonce, request.uid, "1" * 32, request.cgroup_path, 123, 2,
            request.properties, 999, 111, "completed" if terminal else "parked",
            "inactive" if terminal else "active", "dead" if terminal else "running",
            0 if terminal else 1, () if terminal else (4321,), (), "exited", 0))

    def release(self, request):
        self.calls.append(("release", request.unit))
        self.released = True
        if self.release_error:
            raise self.release_error

    def settle(self, request, *, timeout_seconds):
        self.calls.append(("settle", timeout_seconds))
        self.finished = True

    def output(self, request, *, limit):
        self.calls.append(("output", limit))
        return self.result

    def stop(self, request, *, invocation_id, timeout_seconds):
        self.calls.append(("stop", request.unit, invocation_id, timeout_seconds))
        if self.stop_error:
            raise self.stop_error
        self.stopped = True


def owner(port=None):
    return s.SystemdExecutionOwner(port=port or Port(), uid=1000,
                                  packet=Path("/private/paired"), go_executable=Path("/tools/go/bin/go"))


def environment():
    return {"GOTOOLCHAIN": "local", "GOPROXY": "off", "GOSUMDB": "off", "GOWORK": "off",
            "GOENV": "off", "CGO_ENABLED": "0", "GOCACHE": "/private/paired/cache",
            "GOTMPDIR": "/private/paired/tmp", "GOPATH": "/private/paired/modules", "PATH": "/tools/go/bin"}


def run(value, argv=("/tools/go/bin/go", "version"), data=b"", env=None):
    return value.run(argv=argv, cwd=Path("/private/paired"), environment=environment() if env is None else env,
                     stdin=data, timeout_seconds=60, output_limit=131072)


class SystemdOwnerProof(unittest.TestCase):
    # Pure path admission must be cross-platform; production requires actual
    # POSIX paths from the future Linux adapter, not the Windows host Path type.
    def setUp(self):
        self.path_patch = patch.object(
            s, "_path", side_effect=lambda path: str(path).replace("\\", "/"))
        self.path_patch.start()
        self.addCleanup(self.path_patch.stop)
        self.constructor_patch = patch.object(s, "Path", PurePosixPath)
        self.constructor_patch.start()
        self.addCleanup(self.constructor_patch.stop)
        self.expected_env = environment()
        # Path.parent on Windows for POSIX-shaped path is not a Linux semantic;
        # use the platform's own absolute tool spelling in owner fixtures below.

    def test_true_capability_smoke_exact_gate_identity_isolation_and_empty_cgroup(self):
        port = Port()
        value = owner(port)
        receipt = value.capability_smoke()
        self.assertTrue(receipt.descendants_settled)
        self.assertEqual(receipt.boundary, "enforced_job")
        self.assertEqual(value.unresolved_units, ())
        request = port.request
        self.assertEqual(request.argv, ("/usr/bin/true",))
        self.assertEqual(request.environment, ())
        self.assertEqual(request.properties, s.PROPERTIES)
        self.assertTrue(request.unit.startswith("omniforge-j5-"))
        self.assertEqual(request.cgroup_path, "/user.slice/user-1000.slice/user@1000.service/app.slice/" + request.unit)
        names = [call[0] for call in port.calls]
        self.assertLess(names.index("observe"), names.index("release"))
        with self.assertRaises(s.OwnerError):
            value.capability_smoke()

    def test_foreign_unit_manager_invocation_or_cgroup_never_releases(self):
        for change in ({"unit": "foreign.service"}, {"manager_uid": 999}, {"cgroup_path": "/foreign"},
                       {"invocation_id": "0" * 32}, {"cgroup_inode": 0}, {"cgroup_version": 1}):
            with self.subTest(change=change):
                port = Port()
                port.mutate = lambda observed: replace(observed, **change)
                value = owner(port)
                with self.assertRaises(s.OwnerError) as caught:
                    value.capability_smoke()
                self.assertFalse(port.released)
                self.assertFalse(any(c[0] == "stop" for c in port.calls))
                self.assertEqual(len(value.unresolved_units), 1)
                self.assertIsNone(caught.exception.__context__)

    def test_isolation_properties_or_same_netns_refuse_before_target(self):
        for change in ({"properties": tuple((k, False if k == "PrivateNetwork" else v) for k, v in s.PROPERTIES)},
                       {"properties": tuple((k, True if k == "TasksMax" else v) for k, v in s.PROPERTIES)},
                       {"gate_netns_inode": 111}):
            port = Port()
            port.mutate = lambda observed: replace(observed, **change)
            value = owner(port)
            with self.assertRaises(s.OwnerError):
                value.capability_smoke()
            self.assertFalse(port.released)
            self.assertEqual(sum(c[0] == "stop" for c in port.calls), 1)
            self.assertEqual(len(value.unresolved_units), 1)

    def test_pending_descendants_after_leader_completion_never_pass(self):
        port = Port()
        port.resistant = True
        value = owner(port)
        with self.assertRaises(s.OwnerError):
            value.capability_smoke()
        self.assertTrue(port.released)
        self.assertEqual(len(value.unresolved_units), 1)
        self.assertEqual(sum(c[0] == "stop" for c in port.calls), 1)
        with self.assertRaises(s.OwnerError):
            value.capability_smoke()
        self.assertEqual(sum(c[0] == "stop" for c in port.calls), 1)

    def test_startup_failure_retains_unknown_handle_without_guessed_stop(self):
        port = Port()
        port.park_error = RuntimeError("PRIVATE_STARTUP")
        value = owner(port)
        with self.assertRaises(s.OwnerError) as caught:
            value.capability_smoke()
        self.assertEqual(len(value.operations), 1)
        self.assertEqual(len(value.unresolved_units), 1)
        self.assertEqual([c[0] for c in port.calls], ["park"])
        self.assertNotIn("PRIVATE", str(caught.exception))
        self.assertIsNone(caught.exception.__context__)

    def test_control_after_dispatch_attempts_exact_cleanup_then_propagates(self):
        port = Port()
        port.release_error = KeyboardInterrupt("PRIVATE_CONTROL")
        value = owner(port)
        with self.assertRaises(KeyboardInterrupt):
            value.capability_smoke()
        stop = next(c for c in port.calls if c[0] == "stop")
        self.assertEqual(stop[1:], (port.request.unit, "1" * 32, 3))
        self.assertEqual(value.unresolved_units, ())
        self.assertTrue(value.failed)

    def test_stream_closure_output_bound_and_failed_exit_not_success(self):
        for output in (s.BoundedOutput(b"ok", b"", False, False),
                       s.BoundedOutput(b"x" * 131073, b"", False, True),
                       s.BoundedOutput(b"", b"", True, True)):
            port = Port()
            port.result = output
            value = owner(port)
            with self.assertRaises(s.OwnerError):
                value.capability_smoke()
            self.assertFalse(any(c[0] == "stop" for c in port.calls))
            self.assertEqual(bool(value.unresolved_units), not output.streams_closed)
        port = Port()
        port.mutate = lambda observed: replace(observed, exec_status=1) if observed.gate_phase == "completed" else observed
        with self.assertRaises(s.OwnerError):
            owner(port).capability_smoke()

    def test_wrong_command_or_download_environment_rejected_before_park(self):
        value = owner()
        for command in (("/bin/sh", "-c", "anything"), ("/tools/go/bin/go", "build", "./...")):
            with self.assertRaises(s.OwnerError):
                run(value, argv=command)
        with self.assertRaises(s.OwnerError):
            run(value, env={**environment(), "GOPROXY": "https://example.invalid"})
        self.assertEqual(value.operations, [])

    def test_exact_controller_three_phase_abi_and_no_reuse(self):
        value = owner()
        self.assertEqual(run(value).boundary, "enforced_job")
        build = ("/tools/go/bin/go", "build", "-trimpath", "-o", "/private/paired/paired-smoke", ".")
        self.assertEqual(run(value, argv=build).exit_code, 0)
        self.assertEqual(run(value, argv=("/private/paired/paired-smoke",), data=s.fixture.request_bytes()).exit_code, 0)
        self.assertEqual(value.phase, 3)
        self.assertEqual(len(value.operations), 3)
        self.assertEqual(len({operation.request.unit for operation in value.operations}), 3)
        self.assertEqual(value.unresolved_units, ())
        with self.assertRaises(s.OwnerError):
            run(value)

    def test_failed_stop_or_foreign_invocation_retains_exact_unresolved_owner(self):
        port = Port()
        port.release_error = RuntimeError("PRIVATE_OPERATION")
        port.stop_error = RuntimeError("PRIVATE_STOP")
        value = owner(port)
        with self.assertRaises(s.OwnerError) as caught:
            value.capability_smoke()
        self.assertEqual(len(value.unresolved_units), 1)
        self.assertEqual(sum(c[0] == "stop" for c in port.calls), 1)
        self.assertNotIn("PRIVATE", str(caught.exception))
        port = Port()
        port.mutate = lambda observed: replace(observed, invocation_id="2" * 32) if observed.gate_phase == "completed" else observed
        value = owner(port)
        with self.assertRaises(s.OwnerError):
            value.capability_smoke()
        self.assertEqual(len(value.unresolved_units), 1)
        self.assertTrue(all(c[2] == "1" * 32 for c in port.calls if c[0] == "stop"))


if __name__ == "__main__":
    unittest.main()

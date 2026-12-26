"""Scripted process, Windows API and interpreter boundaries. No child or database."""
from contextlib import ExitStack
import ctypes as ct
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from services.api.defense import aggregate, sigma_preview, tool_host as api
from services.api.defense import tool_host_child as child, tool_host_windows as win
from services.api.defense.engine_inputs import digest, encoded

if __package__:
    from . import test_defense_sigma_preview as sigma_examples
else:
    import test_defense_sigma_preview as sigma_examples


def inputs(name):
    if name == "sigma":
        raw = sigma_examples.request(ProcessId=41)
        receipt = sigma_preview._receipt(sigma_preview._decode(raw))
    else:
        data = {"schema": "omniforge.local-aggregate-reference.v1", "grouped": False,
                "rows": [{"ordinal": 0, "disposition": "matched", "group_sha256": None}],
                "expected": {"accepted": 1, "filtered": 1, "unknown": 0, "no_match": 0, "groups": []}}
        raw = aggregate.request_bytes(data, reference_sha256=digest(data))
        receipt = aggregate._receipt(data)
    return raw, receipt


class HostTests(unittest.TestCase):
    def setUp(self):
        self.root = Path.cwd()
        self.exe = self.root / "python.exe"
        self.host = api.Host(root=self.root, executable=self.exe)
        self.raw, self.receipt = inputs("aggregate")
        self.owner = Mock()
        self.owner.wait.return_value = 0
        self.owner.response.return_value = encoded(self.receipt) + b"\n"
        self.owner.settle.return_value = True
        self.now = 10.0
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(api, "_uncertain", False))
        stack.enter_context(patch.object(api, "os", SimpleNamespace(name="nt")))
        stack.enter_context(patch.object(api, "monotonic", side_effect=lambda: self.now))
        self.factory = stack.enter_context(patch.object(api, "Owner", return_value=self.owner))
        self.environment = stack.enter_context(patch.object(child, "environment"))
        self.target = stack.enter_context(patch.object(child, "target"))

    def failure(self, code, *, settled=True, exit_code=None, name="aggregate", data=None, current=None):
        with self.assertRaises(api.ToolError) as caught:
            self.host.run(name, data if data is not None else self.raw, current=current)
        self.assertEqual(caught.exception.observation(),
                         {"code": code, "settled": settled, "exit_code": exit_code})
        self.assertIsNone(caught.exception.__context__)

    def test_two_fixed_profiles_settle_before_publication(self):
        for name in ("aggregate", "sigma"):
            raw, receipt = inputs(name)
            self.owner.reset_mock()
            self.owner.response.return_value = encoded(receipt) + b"\n"
            original = api._TOOLS[name].verify_output
            def verify(a, b):
                self.owner.settle.assert_called_once_with(35.0)
                return original(a, b)
            with patch.object(api._TOOLS[name], "verify_output", side_effect=verify):
                self.assertEqual(self.host.run(name, raw), receipt)
            self.owner.start.assert_called_once_with(self.root, self.exe, name, raw, 30.0, current=None)
            self.owner.wait.assert_called_once_with(30.0, current=None)
            self.owner.response.assert_called_once_with(child.PROFILES[name][3])
            self.environment.assert_called_with(self.root, self.exe)
            self.target.assert_called_with(name)

    def test_closed_preflight_never_acquires(self):
        for name, raw in (("custom", self.raw), ("sigma", self.raw), ("aggregate", self.raw + b"\n"),
                          ("aggregate", b"x" * 262145), ("aggregate", bytearray(self.raw))):
            self.failure("tool_input", name=name, data=raw)
        self.environment.side_effect = OSError("private")
        self.failure("tool_unavailable")
        self.factory.assert_not_called()

    def test_authority_checked_after_admission_before_acquisition(self):
        for reply in (1, None, False, RuntimeError("private")):
            current = Mock(side_effect=[reply])
            self.failure("tool_canceled", current=current)
            current.assert_called_once_with()
        self.assertEqual(self.target.call_count, 4)
        self.factory.assert_not_called()

    def test_authority_lost_at_release_suppresses_verified_receipt(self):
        checks = []
        with patch.object(aggregate, "verify_output", wraps=aggregate.verify_output) as verify:
            def current():
                checks.append((self.owner.settle.call_count, verify.call_count))
                if not self.factory.called:
                    return True
                raise RuntimeError("private")
            self.failure("tool_canceled", current=current, exit_code=0)
            self.assertEqual(checks, [(0, 0), (1, 1)])
            self.owner.start.assert_called_once_with(self.root, self.exe, "aggregate", self.raw,
                                                     30.0, current=current)
            self.owner.wait.assert_called_once_with(30.0, current=current)
            verify.assert_called_once()

    def test_wait_cancellation_settles_and_cannot_override_uncertainty(self):
        self.owner.wait.side_effect = win.Canceled()
        self.failure("tool_canceled", current=lambda: True)
        self.owner.settle.assert_called_once_with(35.0)
        self.owner.settle.return_value = False
        self.failure("tool_unsettled", current=lambda: True, settled=False)
        self.owner.response.assert_not_called()

    def test_partial_failure_exit_and_response_refusals(self):
        self.owner.start.side_effect = RuntimeError("private")
        self.failure("tool_start")
        self.owner.wait.assert_not_called()
        self.owner.start.side_effect = None
        self.owner.wait.return_value = 5
        self.failure("tool_exit", exit_code=5)
        self.owner.wait.return_value = 123
        self.failure("tool_exit")
        self.owner.response.assert_not_called()
        self.owner.wait.return_value = 0
        self.owner.response.return_value = b"forged\n"
        self.failure("tool_output", exit_code=0)
        self.owner.response.side_effect = RuntimeError("private")
        self.failure("tool_output", exit_code=0)
        self.assertEqual(self.owner.settle.call_count, 5)

    def test_timeout_and_late_success_never_release(self):
        self.owner.wait.side_effect = TimeoutError()
        self.failure("tool_timeout")
        self.owner.wait.side_effect = None
        def late(cap):
            self.now = 30
            return encoded(self.receipt) + b"\n"
        self.owner.response.side_effect = late
        self.failure("tool_timeout", exit_code=0)
        self.owner.settle.assert_called_with(35.0)

    def test_unsettled_latches_and_prevents_verification(self):
        self.owner.settle.side_effect = OSError("private")
        with patch.object(aggregate, "verify_output") as verify:
            self.failure("tool_unsettled", settled=False, exit_code=0)
            self.failure("tool_unsettled", settled=False)
            verify.assert_not_called()
            self.factory.assert_called_once()

    def test_late_settlement_never_promotes_a_good_response(self):
        def late(deadline):
            self.now = deadline
            return True
        self.owner.settle.side_effect = late
        self.failure("tool_unsettled", settled=False, exit_code=0)

    def test_reentry_and_control_propagation(self):
        def start(*args, **kwargs):
            self.failure("tool_busy")
            raise KeyboardInterrupt
        self.owner.start.side_effect = start
        with self.assertRaises(KeyboardInterrupt):
            self.host.run("aggregate", self.raw)
        self.owner.settle.assert_called_once()


class Kernel:
    """Public handles are integers only. No WinDLL construction or host calls."""
    def __init__(self, fault=None):
        self.fault = fault
        self.trace = []
        self.closed = []
        self.handles = iter(range(10, 100))
        self.error = 0
        self.active = 0
        self.waits = []
        self.data = [b"", b"response"]

    def CreateJobObjectW(self, *args):
        return 1

    def SetInformationJobObject(self, handle, info, limits, size):
        self.config = limits._obj
        return 1

    def QueryInformationJobObject(self, handle, info, buffer, size, used):
        used._obj.value = size
        obj = buffer._obj
        if info == 9:
            obj.flags, obj.active = self.config.flags, self.config.active
            obj.job_memory = 0 if self.fault == "limits" else self.config.job_memory
        else:
            obj.active, obj.total = self.active, 1
        return 1

    def CreateFileMappingW(self, *args):
        return 2

    def MapViewOfFile(self, *args):
        return 123

    def UnmapViewOfFile(self, *args):
        return 1

    def DuplicateHandle(self, origin, handle, target, output, rights, inherit, flags):
        assert rights == 4 and inherit == 1 and flags == 0
        output._obj.value = 3
        return 1

    def CreateFileW(self, path, *args):
        assert path == "NUL"
        return 4

    def CreatePipe(self, read, write, *args):
        read._obj.value, write._obj.value = next(self.handles), next(self.handles)
        if read._obj.value == 12 and self.fault == "pipe_interrupt":
            raise KeyboardInterrupt()
        if read._obj.value == 12 and self.fault == "pipe_second":
            return False
        return self.fault != "pipe"

    def SetHandleInformation(self, *args):
        return 1

    def GetSystemWindowsDirectoryW(self, buffer, length):
        buffer.value = r"C:\Windows"
        return len(buffer.value)

    def InitializeProcThreadAttributeList(self, buffer, count, reserved, size):
        assert count == 2
        if buffer is None:
            size._obj.value = 128
            self.error = 122
            return 0
        return 1

    def UpdateProcThreadAttribute(self, attrs, reserved, key, handles, size, *args):
        self.trace.append((key, list(handles)))
        return 1

    def DeleteProcThreadAttributeList(self, *args):
        self.trace.append("delete")

    def CreateProcessW(self, image, command, ps, ts, inherit, flags, env, root, startup, pi):
        self.command = command.value
        self.env = env[:]
        self.flags = flags
        self.trace.append("start")
        if self.fault == "no_result":
            raise RuntimeError("no return")
        assert inherit and startup._obj.stdin == 4 and startup._obj.stdout == 11 and startup._obj.stderr == 13
        pi._obj.process, pi._obj.thread = 5, 6
        self.active = 1
        if self.fault == "partial":
            raise RuntimeError("after acquisition")
        return 1

    def IsProcessInJob(self, process, job, member):
        self.trace.append("member")
        member._obj.value = self.fault != "member"
        return 1

    def ResumeThread(self, handle):
        self.trace.append("resume")
        return 1

    def WaitForSingleObject(self, handle, millis):
        self.trace.append("wait")
        self.waits.append(millis)
        if self.active and self.fault == "timeout":
            return 258
        self.active = 0
        return 0

    def TerminateJobObject(self, job, code):
        self.trace.append("kill")
        self.active = 0
        return 1

    def GetExitCodeProcess(self, handle, code):
        code._obj.value = 0
        return 1

    def PeekNamedPipe(self, pipe, data, n, read, available, left):
        raw = self.data[0 if pipe.value == 12 else 1]
        if not raw:
            self.error = 109
            return 0
        available._obj.value = len(raw)
        return 1

    def ReadFile(self, pipe, buffer, size, read, overlapped):
        buffer.raw = self.data[1]
        read._obj.value = size
        self.data[1] = b""
        return 1

    def CloseHandle(self, handle):
        assert handle not in self.closed
        self.closed.append(handle)
        if handle == 6 and self.fault == "interrupt":
            raise KeyboardInterrupt()
        return handle != 5 or self.fault != "close"


class OwnershipTests(unittest.TestCase):
    def setUp(self):
        self.k = Kernel()
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(win, "_kernel", return_value=self.k))
        stack.enter_context(patch.object(win, "monotonic", return_value=1))
        stack.enter_context(patch.object(child, "_absolute", side_effect=lambda value: value))
        stack.enter_context(patch.object(ct, "get_last_error", create=True, side_effect=lambda: self.k.error))
        self.copy = stack.enter_context(patch.object(ct, "memmove"))
        self.owner = win.Owner()

    def start(self, current=None):
        self.owner.start(Path("tools"), Path("python.exe"), "aggregate", b"private", 10, current=current)

    def test_fixed_launch_containment_completion_and_handle_settlement(self):
        self.assertEqual(tuple(map(ct.sizeof, (win.Limits, win.Accounting, win.Startup, win.Process))),
                         (144, 48, 112, 24))
        self.start()
        self.assertEqual(self.k.config.active, 1)
        self.assertEqual(self.k.config.job_memory, 512 << 20)
        self.assertEqual(self.k.config.flags, 0x2208)
        self.assertEqual(self.k.flags, 0x0008040C)
        self.assertEqual(self.k.env, "SystemRoot=C:\\Windows\0\0")
        self.assertIn(' -I -S -B "', self.k.command)
        self.assertTrue(self.k.command.endswith('tool_host_child.py" --fixed-local-aggregate-v1 3'))
        self.assertNotIn("private", self.k.command)
        self.assertEqual(self.k.trace, [(0x2000D, [1]), (0x20002, [4, 11, 13, 3]),
                                        "start", "delete", "member", "resume"])
        self.assertEqual(self.owner.wait(10), 0)
        self.assertEqual(self.owner.response(2048), b"response")
        self.assertTrue(self.owner.settle(15))
        self.assertEqual(sorted(self.k.closed), [1, 2, 3, 4, 5, 6, 10, 11, 12, 13])
        self.assertNotIn("kill", self.k.trace)

    def test_failed_pipe_outputs_never_enter_cleanup(self):
        for fault, owned in (("pipe", [1, 2, 3, 4]), ("pipe_second", [1, 2, 3, 4, 10, 11])):
            self.k.__init__(fault)
            self.owner = win.Owner()
            with self.assertRaises(OSError):
                self.start()
            self.assertTrue(self.owner.settle(15))
            self.assertEqual(sorted(self.k.closed), owned)
            self.assertNotIn("start", self.k.trace)

    def test_interrupted_pipe_keeps_prior_pair_and_latches_unknown(self):
        self.k.fault = "pipe_interrupt"
        with self.assertRaises(KeyboardInterrupt):
            self.start()
        self.assertFalse(self.owner.settle(15))
        self.assertEqual(sorted(self.k.closed), [1, 2, 3, 4, 10, 11])
        self.assertNotIn("start", self.k.trace)

    def test_partial_creation_and_failed_membership_do_not_resume(self):
        for fault in ("limits", "partial", "member"):
            self.k.__init__(fault)
            self.owner = win.Owner()
            with self.assertRaises((RuntimeError, OSError)):
                self.start()
            self.assertTrue(self.owner.settle(15))
            self.assertNotIn("resume", self.k.trace)
            if fault in {"member", "partial"}:
                self.assertIn("kill", self.k.trace)
                self.assertIn("wait", self.k.trace)
                self.assertIn(5, self.k.closed)

    def test_revoke_suspended_child_before_resume(self):
        with self.assertRaises(win.Canceled):
            self.start(current=lambda: False)
        self.assertTrue(self.owner.settle(15))
        self.assertNotIn("resume", self.k.trace)
        self.assertEqual(self.k.trace[-3:], ["member", "kill", "wait"])
        self.assertEqual(sorted(self.k.closed), [1, 2, 3, 4, 5, 6, 10, 11, 12, 13])

    def test_revoke_during_sliced_wait_still_joins_and_closes(self):
        self.k.fault = "timeout"
        self.start()
        current = Mock(side_effect=[True, True, False])
        with self.assertRaises(win.Canceled):
            self.owner.wait(10, current=current)
        self.assertEqual(self.k.waits, [250, 250])
        self.assertTrue(self.owner.settle(15))
        self.assertEqual(current.call_count, 3)
        self.assertEqual(self.k.trace[-3:], ["wait", "kill", "wait"])
        self.assertEqual(sorted(self.k.closed), [1, 2, 3, 4, 5, 6, 10, 11, 12, 13])

    def test_timeout_kills_only_job_and_still_waits(self):
        self.k.fault = "timeout"
        self.start()
        with self.assertRaises(TimeoutError):
            self.owner.wait(10)
        self.assertTrue(self.owner.settle(15))
        self.assertEqual(self.k.trace[-3:], ["wait", "kill", "wait"])

    def test_no_creation_result_remains_unknown(self):
        self.k.fault = "no_result"
        with self.assertRaises(RuntimeError):
            self.start()
        self.assertFalse(self.owner.settle(15))
        self.assertIn("kill", self.k.trace)
        self.assertNotIn("resume", self.k.trace)
        self.assertIn(1, self.k.closed)

    def test_control_during_cleanup_does_not_skip_remaining_handles(self):
        self.start()
        self.k.fault = "interrupt"
        with self.assertRaises(KeyboardInterrupt):
            self.owner.settle(15)
        self.assertEqual(sorted(self.k.closed), [1, 2, 3, 4, 5, 6, 10, 11, 12, 13])
        self.assertFalse(self.owner.settle(15))
        self.assertEqual(self.k.trace.count("kill"), 1)

    def test_output_overflow_diagnostics_and_close_loss(self):
        self.start()
        self.owner.wait(10)
        self.k.data[0] = b"x"
        with self.assertRaises(OSError):
            self.owner.response(2048)
        self.k.data[0] = b""
        with self.assertRaises(OSError):
            self.owner.response(4)
        self.k.fault = "close"
        self.assertFalse(self.owner.settle(15))
        self.assertTrue({10, 12, 1} <= set(self.k.closed))


class ChildTests(unittest.TestCase):
    def test_startup_failure_consumes_nothing_and_no_dynamic_mode(self):
        with patch.object(child, "_request") as read, patch.object(child.sys, "argv", ["entry", "custom"]):
            self.assertEqual(child.main(), 8)
            read.assert_not_called()
        with patch.object(child, "_startup", side_effect=OSError), patch.object(child, "_request") as read:
            self.assertEqual(child.main(), 8)
            read.assert_not_called()

    def test_checked_profile_consumes_one_section_and_refuses_python_side_effects(self):
        observed = BytesIO()
        def profile(source, stream):
            self.assertEqual(source.read(), b"only this projection")
            stream.write(b"ok")
            return 0
        with patch.object(child, "_startup", return_value=(profile, 123, 2048)), \
                patch.object(child, "_request", return_value=b"only this projection") as read, \
                patch.object(child.sys, "stdout", SimpleNamespace(buffer=observed)):
            self.assertEqual(child.main(), 0)
            read.assert_called_once_with(123, 2048)
        self.assertEqual(observed.getvalue(), b"ok")
        for event in ("subprocess.Popen", "socket.connect", "os.mkdir", "os.system"):
            with self.assertRaises(PermissionError):
                child._guard(event, ())
        with self.assertRaises(PermissionError):
            child._guard("open", ("ignored", None, child.os.O_WRONLY))

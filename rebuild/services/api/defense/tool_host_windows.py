"""Narrow Windows x64 owner for one fixed local defense profile."""
import ctypes as ct
from pathlib import Path
from time import monotonic, sleep

from . import tool_host_child as child


MEMORY_LIMIT = 512 * 1024 * 1024
_CHECK_MS = 250
_LIMIT_FLAGS = 0x2000 | 0x200 | 0x08  # kill on close, job memory, active processes
_INVALID = ct.c_void_p(-1).value
P, D, S, Q = ct.c_void_p, ct.c_uint32, ct.c_size_t, ct.c_int64


class Limits(ct.Structure):
    _fields_ = [("process_time", Q), ("job_time", Q), ("flags", D), ("min_ws", S),
                ("max_ws", S), ("active", D), ("affinity", S), ("priority", D), ("scheduling", D),
                ("io", Q * 6), ("process_memory", S), ("job_memory", S), ("peak_process", S), ("peak_job", S)]


class Accounting(ct.Structure):
    _fields_ = [("times", Q * 4), ("faults", D), ("total", D), ("active", D), ("terminated", D)]


class Startup(ct.Structure):
    _fields_ = [("size", D), ("strings", P * 3), ("coordinates", D * 7), ("flags", D),
                ("show_reserved", D), ("reserved", P), ("stdin", P), ("stdout", P),
                ("stderr", P), ("attributes", P)]


class Process(ct.Structure):
    _fields_ = [("process", P), ("thread", P), ("pid", D), ("tid", D)]


def _ok(value):
    if not value:
        raise OSError("tool_native")


class Canceled(Exception):
    """The server no longer confirms permission to run or release."""


def check_current(current):
    if current is None:
        return
    try:
        if current() is True:
            return
    except Exception:
        pass
    raise Canceled()


def _kernel():
    _ok(tuple(map(ct.sizeof, (Limits, Accounting, Startup, Process))) == (144, 48, 112, 24))
    k = ct.WinDLL("kernel32", use_last_error=True)
    wide = ct.c_wchar_p
    specs = {
        "CreateJobObjectW": (P, P, wide), "SetInformationJobObject": (D, P, D, P, D),
        "QueryInformationJobObject": (D, P, D, P, D, P), "GetSystemWindowsDirectoryW": (D, P, D),
        "CreateFileMappingW": (P, P, P, D, D, D, wide), "MapViewOfFile": (P, P, D, D, D, S),
        "UnmapViewOfFile": (D, P), "DuplicateHandle": (D, P, P, P, P, D, D, D),
        "CreateFileW": (P, wide, D, D, P, D, D, P), "CreatePipe": (D, P, P, P, D),
        "SetHandleInformation": (D, P, D, D), "InitializeProcThreadAttributeList": (D, P, D, D, P),
        "UpdateProcThreadAttribute": (D, P, D, S, P, S, P, P), "DeleteProcThreadAttributeList": (None, P),
        "CreateProcessW": (D, wide, P, P, P, D, D, P, wide, P, P),
        "IsProcessInJob": (D, P, P, P), "ResumeThread": (D, P), "WaitForSingleObject": (D, P, D),
        "GetExitCodeProcess": (D, P, P), "TerminateJobObject": (D, P, D), "CloseHandle": (D, P),
        "PeekNamedPipe": (D, P, P, D, P, P, P), "ReadFile": (D, P, P, D, P, P),
    }
    for name, (result, *args) in specs.items():
        fn = getattr(k, name)
        fn.restype, fn.argtypes = result, args
    return k


class Owner:
    """No blocking pipe writer, disk staging, polling thread or PID lookup."""

    def __init__(self):
        self.k = _kernel()
        self.job, self.section, self.reader, self.null = P(), P(), P(), P()
        self.out, self.err, self.out_child, self.err_child = P(), P(), P(), P()
        self.pi = Process()
        self.possible = self.quiet = self.uncertain = self.settling = False

    def _drop(self, cell):
        value, cell.value = cell.value, None
        if value and value != _INVALID:
            try:
                _ok(self.k.CloseHandle(value))
            except BaseException:
                self.uncertain = True
                raise

    def _query(self, info, data):
        used = D()
        _ok(self.k.QueryInformationJobObject(self.job, info, ct.byref(data), ct.sizeof(data), ct.byref(used)))
        _ok(used.value == ct.sizeof(data))
        return data

    def _limits(self):
        self.job.value = self.k.CreateJobObjectW(None, None)
        _ok(self.job.value)
        limits = Limits(flags=_LIMIT_FLAGS, active=1, job_memory=MEMORY_LIMIT)
        _ok(self.k.SetInformationJobObject(self.job, 9, ct.byref(limits), ct.sizeof(limits)))
        actual = self._query(9, Limits())
        _ok(actual.flags == _LIMIT_FLAGS and actual.active == 1 and actual.job_memory == MEMORY_LIMIT)

    def _input(self, request, limit):
        # A pagefile-backed section. Only its read-only duplicate is inherited.
        _ok(0 < len(request) <= limit)
        self.section.value = self.k.CreateFileMappingW(_INVALID, None, 4, 0, limit + 4, None)
        _ok(self.section.value)
        address = self.k.MapViewOfFile(self.section, 2, 0, 0, limit + 4)
        _ok(address)
        try:
            ct.memmove(address, len(request).to_bytes(4, "little") + request, len(request) + 4)
        finally:
            try:
                _ok(self.k.UnmapViewOfFile(address))
            except BaseException:
                self.uncertain = True
                raise
        _ok(self.k.DuplicateHandle(_INVALID, self.section, _INVALID, ct.byref(self.reader), 4, 1, 0))
        self._drop(self.section)

    def _streams(self):
        self.null.value = self.k.CreateFileW("NUL", 0x80000000, 3, None, 3, 0x80, None)
        _ok(self.null.value and self.null.value != _INVALID)
        for output, writer in ((self.out, self.out_child), (self.err, self.err_child)):
            # CreatePipe leaves both output cells undefined on FALSE. Only
            # a confirmed success transfers a pair to our cleanup ledger.
            read, write = P(), P()
            try:
                created = self.k.CreatePipe(ct.byref(read), ct.byref(write), None, 8192)
                if created:
                    output.value, writer.value = read.value, write.value
            except BaseException:
                self.uncertain = True
                raise
            _ok(created)
        for handle in (self.null, self.out_child, self.err_child):
            _ok(self.k.SetHandleInformation(handle, 1, 1))

    def _create(self, executable, root, argument):
        _ok(argument in {profile[1] for profile in child.PROFILES.values()})
        entry = child._absolute(Path(child.__file__))
        command = ct.create_unicode_buffer(
            f'"{executable}" -I -S -B "{entry}" {argument} {self.reader.value}')
        system = ct.create_unicode_buffer(512)
        _ok(0 < self.k.GetSystemWindowsDirectoryW(system, len(system)) < len(system))
        env = ct.create_unicode_buffer("SystemRoot=" + system.value + "\0")
        size = S()
        _ok(not self.k.InitializeProcThreadAttributeList(None, 2, 0, ct.byref(size))
            and ct.get_last_error() == 122 and 0 < size.value <= 65536)
        attrs = ct.create_string_buffer(size.value)
        job = (P * 1)(self.job.value)
        inherited = (P * 4)(self.null.value, self.out_child.value, self.err_child.value, self.reader.value)
        startup = Startup(size=ct.sizeof(Startup), flags=0x100, stdin=inherited[0], stdout=inherited[1],
                          stderr=inherited[2], attributes=ct.addressof(attrs))
        _ok(self.k.InitializeProcThreadAttributeList(attrs, 2, 0, ct.byref(size)))
        try:
            for key, handles in ((0x2000D, job), (0x20002, inherited)):
                _ok(self.k.UpdateProcThreadAttribute(attrs, 0, key, handles, ct.sizeof(handles), None, None))
            # No shell, no console, Unicode environment, exact job membership
            # at creation, inherited handles restricted at creation, suspended.
            # DETACHED_PROCESS keeps the interpreter independent of the
            # console host. All three standard handles are explicit.
            flags = 0x8 | 0x400 | 0x80000 | 4
            self.possible = True
            created = self.k.CreateProcessW(str(executable), command, None, None, 1, flags, env, str(root),
                                            ct.byref(startup), ct.byref(self.pi))
            self.possible = bool(created or self.pi.process or self.pi.thread)
            _ok(created and self.pi.process and self.pi.thread)
        finally:
            try:
                self.k.DeleteProcThreadAttributeList(attrs)
            except BaseException:
                self.uncertain = True
                raise

    def start(self, root, executable, name, request, deadline, *, current=None):
        _, argument, limit, _, _ = child.PROFILES[name]
        self._limits()
        self._input(request, limit)
        self._streams()
        if monotonic() >= deadline:
            raise TimeoutError()
        self._create(executable, root, argument)
        member = D()
        _ok(self.k.IsProcessInJob(self.pi.process, self.job, ct.byref(member)) and member.value)
        for cell in (self.null, self.out_child, self.err_child, self.reader):
            self._drop(cell)
        check_current(current)
        if monotonic() >= deadline:
            raise TimeoutError()
        _ok(self.k.ResumeThread(self.pi.thread) == 1)

    def _join(self, deadline, *, current=None):
        # Settlement calls this without a callback. A denied or unavailable
        # authority must never prevent the independent post-kill wait.
        while True:
            check_current(current)
            wait_ms = max(0, int((deadline - monotonic()) * 1000))
            sliced = current is not None and wait_ms > _CHECK_MS
            code = self.k.WaitForSingleObject(self.pi.process, _CHECK_MS if sliced else wait_ms)
            if code == 258:  # WAIT_TIMEOUT
                if sliced:
                    continue
                raise TimeoutError()
            _ok(code == 0)
            break
        next_check = monotonic()
        while True:
            accounting = self._query(1, Accounting())
            if not accounting.active:
                self.quiet = True
                return accounting
            if current is not None and monotonic() >= next_check:
                check_current(current)
                next_check = monotonic() + _CHECK_MS / 1000
            if monotonic() >= deadline:
                raise TimeoutError()
            sleep(0.005)

    def wait(self, deadline, *, current=None):
        accounting = self._join(deadline, current=current)
        _ok(accounting.total == 1 and not accounting.terminated)
        code = D()
        _ok(self.k.GetExitCodeProcess(self.pi.process, ct.byref(code)))
        return code.value

    def _read(self, stream, cap):
        # All writers must be gone already. Never issue a ReadFile unless
        # the exact byte count is available on this privately owned pipe.
        data, count = bytearray(), D()
        while True:
            if not self.k.PeekNamedPipe(stream, None, 0, None, ct.byref(count), None):
                _ok(ct.get_last_error() == 109)  # ERROR_BROKEN_PIPE proves EOF
                return bytes(data)
            _ok(0 < count.value <= cap - len(data))
            chunk = ct.create_string_buffer(count.value)
            _ok(self.k.ReadFile(stream, chunk, len(chunk), ct.byref(count), None))
            _ok(count.value == len(chunk))
            data.extend(chunk.raw)

    def response(self, cap):
        _ok(self.quiet)
        self._read(self.err, 0)
        return self._read(self.out, cap)

    def settle(self, deadline):
        # Positive wait and zero active accounting are separate from kill.
        # Even failed termination cannot skip subsequent observations/closes.
        if self.settling:
            return False
        self.settling = True
        control = None

        def attempt(action, *args):
            nonlocal control
            try:
                action(*args)
            except BaseException as error:
                self.uncertain = True
                if not isinstance(error, Exception) and control is None:
                    control = error

        if not self.quiet and self.possible:
            attempt(lambda: _ok(self.k.TerminateJobObject(self.job, 1)))
            if self.pi.process:
                attempt(self._join, deadline)
            else:
                self.uncertain = True
        for cell in (P(self.pi.thread), P(self.pi.process), self.reader, self.section, self.null,
                     self.out_child, self.err_child, self.out, self.err, self.job):
            attempt(self._drop, cell)
        if control is not None:
            raise control
        return not self.uncertain and monotonic() < deadline

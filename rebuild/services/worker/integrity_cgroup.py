"""Read-only Linux cgroup2 telemetry for one trusted adapter-owned directory FD."""
import ctypes
from dataclasses import dataclass
import os
import re
import stat
import sys


CGROUP2_SUPER_MAGIC = 0x63677270
MAX_FILE_BYTES = 4096
_FILES = ("cpu.stat", "memory.peak", "cpu.max", "memory.max", "pids.max", "cgroup.events")
_UINT64_MAX = (1 << 64) - 1
_ERRORS = {
    "invalid_identity": "Supply the trusted cgroup2 directory identity and descriptor.",
    "identity_refused": "The cgroup2 directory identity could not be confirmed.",
    "unavailable": "Required cgroup2 telemetry is unavailable.",
    "invalid_data": "Required cgroup2 telemetry is invalid or unbounded.",
}


class CgroupObservationError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(_ERRORS[code])


@dataclass(frozen=True, slots=True)
class CgroupIdentity:
    device: int
    inode: int
    filesystem_type: int = CGROUP2_SUPER_MAGIC


@dataclass(frozen=True, slots=True)
class CgroupObservation:
    identity: CgroupIdentity
    cpu_total_ns: int
    memory_peak_bytes: int
    cpu_quota_us: int
    cpu_period_us: int
    memory_max_bytes: int
    pids_max: int
    populated: bool


def _filesystem_type(fd):
    # Linux fstatfs writes its native struct into an oversized aligned buffer;
    # only its first native long (f_type) is consumed. No path is resolved.
    buffer = (ctypes.c_long * 64)()
    function = ctypes.CDLL(None, use_errno=True).fstatfs
    function.argtypes = (ctypes.c_int, ctypes.c_void_p)
    function.restype = ctypes.c_int
    if function(fd, ctypes.byref(buffer)) != 0:
        raise OSError()
    return buffer[0]


class _KernelReader:
    def identify(self, fd):
        if sys.platform != "linux":
            raise OSError()
        value = os.fstat(fd)
        if not stat.S_ISDIR(value.st_mode):
            raise OSError()
        return CgroupIdentity(value.st_dev, value.st_ino, _filesystem_type(fd))

    def read(self, fd, name):
        if name not in _FILES:
            raise OSError()
        child = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            before = os.fstat(child)
            if not stat.S_ISREG(before.st_mode) or before.st_dev != os.fstat(fd).st_dev:
                raise OSError()
            result = bytearray()
            while len(result) <= MAX_FILE_BYTES:
                part = os.read(child, MAX_FILE_BYTES + 1 - len(result))
                if not part:
                    break
                result.extend(part)
            after = os.fstat(child)
            if (before.st_dev, before.st_ino, before.st_mode) != (after.st_dev, after.st_ino, after.st_mode):
                raise OSError()
            return bytes(result)
        finally:
            os.close(child)


def _identity(value):
    return (type(value) is CgroupIdentity and type(value.device) is int and value.device >= 0
            and type(value.inode) is int and value.inode > 0
            and type(value.filesystem_type) is int and value.filesystem_type == CGROUP2_SUPER_MAGIC)


def _number(value, *, positive=False):
    if not re.fullmatch(r"[0-9]{1,20}", value, re.ASCII):
        raise CgroupObservationError("invalid_data")
    number = int(value)
    if number > _UINT64_MAX or (positive and number == 0):
        raise CgroupObservationError("invalid_data")
    return number


def _fields(text, required):
    result = {}
    for line in text.splitlines():
        parts = line.split()
        if (len(parts) != 2 or re.fullmatch(r"[a-z][a-z0-9_.]*", parts[0], re.ASCII) is None
                or parts[0] in result):
            raise CgroupObservationError("invalid_data")
        result[parts[0]] = _number(parts[1])
    if not required <= result.keys():
        raise CgroupObservationError("invalid_data")
    return result


def observe_cgroup(directory_fd, expected_identity, *, reader=None):
    """Production reads kernel files only; reader is an explicit synthetic test seam.

    The trusted adapter owns and retains this exact directory FD nonconcurrently.
    A returned populated=False is an observation, never cleanup confirmation.
    Snapshots span multiple reads and do not claim atomic counter/control capture.
    """
    if type(directory_fd) is not int or not 0 <= directory_fd <= 2147483647 or not _identity(expected_identity):
        raise CgroupObservationError("invalid_identity")
    reader = _KernelReader() if reader is None else reader
    try:
        def confirm():
            actual = reader.identify(directory_fd)
            if not _identity(actual) or actual != expected_identity:
                raise CgroupObservationError("identity_refused")
        data = {}
        confirm()
        for name in _FILES:
            confirm()
            raw = reader.read(directory_fd, name)
            if type(raw) is not bytes or not 0 < len(raw) <= MAX_FILE_BYTES:
                raise CgroupObservationError("invalid_data")
            data[name] = raw.decode("ascii", errors="strict").strip()
            confirm()
        cpu = _fields(data["cpu.stat"], {"usage_usec", "user_usec", "system_usec"})
        events = _fields(data["cgroup.events"], {"populated"})
        if events["populated"] not in (0, 1) or events.get("frozen", 0) not in (0, 1):
            raise CgroupObservationError("invalid_data")
        quota = data["cpu.max"].split()
        if len(quota) != 2:
            raise CgroupObservationError("invalid_data")
        result = CgroupObservation(
            expected_identity, cpu["usage_usec"] * 1000, _number(data["memory.peak"]),
            _number(quota[0], positive=True), _number(quota[1], positive=True),
            _number(data["memory.max"], positive=True), _number(data["pids.max"], positive=True),
            events["populated"] == 1,
        )
        confirm()
        return result
    except CgroupObservationError:
        raise
    except (UnicodeError, ValueError, TypeError, OSError, AttributeError, OverflowError):
        raise CgroupObservationError("unavailable") from None

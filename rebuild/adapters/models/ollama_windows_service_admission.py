"""Default-off Windows process and TCP identity gate for the local chat POST."""

from collections.abc import Callable
import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field
import os
import re
import socket
import struct
import sys
import time
from uuid import UUID

from adapters.models.ollama_local import LocalChatProfile
from adapters.models.ollama_loopback_transport import ServiceAdmission, SocketAddress


_PEER = ("127.0.0.1", 11434)
_IPV4_LOOPBACK_DWORD = 0x0100007F
_TCP_TABLE_OWNER_PID_CONNECTIONS = 4
_MIB_TCP_STATE_ESTABLISHED = 5
_WAIT_TIMEOUT = 258
_LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x800
_TABLE_LIMIT = 1024 * 1024
_IMAGE_PATH_LIMIT = 4096
_COUNT = struct.Struct("<I")
_TCP_ROW = struct.Struct("<6I")
_LOCAL_EXE = re.compile(r'[A-Za-z]:\\[^<>:"/|?*\x00-\x1f\x7f]+\.exe', re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class WindowsExecutableManifest:
    image_path: str = field(repr=False)
    engine_version: str
    engine_sha256: str


@dataclass(frozen=True, slots=True)
class OwnedWindowsServiceRun:
    run_id: UUID
    process_handle: int = field(repr=False)
    process_id: int
    creation_filetime: int


OwnerAdmission = Callable[
    [OwnedWindowsServiceRun, WindowsExecutableManifest, SocketAddress, SocketAddress, float], bool
]


def _local_image_path(path: str) -> bool:
    return (type(path) is str and len(path) < _IMAGE_PATH_LIMIT and bool(_LOCAL_EXE.fullmatch(path))
            and all(part and not part.endswith((".", " ")) for part in path[3:].split("\\")))


def _endpoint(endpoint: SocketAddress) -> bool:
    return (type(endpoint) is tuple and len(endpoint) == 2 and type(endpoint[0]) is str
            and endpoint[0] == _PEER[0] and type(endpoint[1]) is int and 0 < endpoint[1] <= 65535)


def _bound_tcp_pair(table: bytes, client_port: int, client_pid: int, service_pid: int) -> bool:
    if not _COUNT.size <= len(table) <= _TABLE_LIMIT:
        return False
    count, = _COUNT.unpack_from(table)
    if count > (len(table) - _COUNT.size) // _TCP_ROW.size:
        return False

    client, peer = socket.htons(client_port), socket.htons(_PEER[1])
    client_owners, peer_owners = [], []
    for index in range(count):
        state, local_ip, local, remote_ip, remote, owner = _TCP_ROW.unpack_from(table, _COUNT.size + index * _TCP_ROW.size)
        if state != _MIB_TCP_STATE_ESTABLISHED or local_ip != _IPV4_LOOPBACK_DWORD or remote_ip != _IPV4_LOOPBACK_DWORD:
            continue
        ports = (local & 0xFFFF, remote & 0xFFFF)
        if ports == (client, peer):
            client_owners.append(owner)
        elif ports == (peer, client):
            peer_owners.append(owner)
    return client_owners == [client_pid] and peer_owners == [service_pid]


class _WindowsIdentity:
    def __init__(self):
        kernel = ctypes.WinDLL("kernel32.dll", winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        ip_helper = ctypes.WinDLL("iphlpapi.dll", winmode=_LOAD_LIBRARY_SEARCH_SYSTEM32)
        self.process_id = kernel.GetProcessId
        self.process_id.argtypes = [wintypes.HANDLE]
        self.process_id.restype = wintypes.DWORD
        self.wait = kernel.WaitForSingleObject
        self.wait.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        self.wait.restype = wintypes.DWORD
        self.process_times = kernel.GetProcessTimes
        self.process_times.argtypes = [wintypes.HANDLE, *([ctypes.POINTER(wintypes.FILETIME)] * 4)]
        self.process_times.restype = wintypes.BOOL
        self.image_name = kernel.QueryFullProcessImageNameW
        self.image_name.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, wintypes.LPDWORD]
        self.image_name.restype = wintypes.BOOL
        self.connections = ip_helper.GetExtendedTcpTable
        self.connections.argtypes = [ctypes.c_void_p, wintypes.LPDWORD, wintypes.BOOL, wintypes.ULONG,
                                     ctypes.c_int, wintypes.ULONG]
        self.connections.restype = wintypes.DWORD

    def process(self, handle: int) -> tuple[int, int, str] | None:
        pid = self.process_id(handle)
        if not pid or not self.running(handle):
            return None
        times = (wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME())
        if not self.process_times(handle, *(ctypes.byref(value) for value in times)):
            return None
        created = (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
        path = ctypes.create_unicode_buffer(_IMAGE_PATH_LIMIT)
        length = wintypes.DWORD(len(path))
        if not self.image_name(handle, 0, path, ctypes.byref(length)) or not 0 < length.value < len(path):
            return None
        return pid, created, path.value

    def running(self, handle: int) -> bool:
        return self.wait(handle, 0) == _WAIT_TIMEOUT

    def tcp_table(self) -> bytes:
        buffer = ctypes.create_string_buffer(_TABLE_LIMIT)
        length = wintypes.DWORD(len(buffer))
        result = self.connections(buffer, ctypes.byref(length), False, socket.AF_INET, _TCP_TABLE_OWNER_PID_CONNECTIONS, 0)
        return ctypes.string_at(buffer, length.value) if result == 0 and 0 < length.value <= len(buffer) else b""


def make_windows_service_admission(
    *,
    enabled: bool = False,
    profile: LocalChatProfile | None = None,
    manifest: WindowsExecutableManifest | None = None,
    run: OwnedWindowsServiceRun | None = None,
    admit_owned_peer: OwnerAdmission | None = None,
) -> ServiceAdmission:
    """Build the pre-send gate for one caller-owned run and pinned local image.

    The app owner must retain the exact process handle with query and synchronize
    rights, prove the executable bytes bound to that process, and admit the exact
    run and connected endpoints on each call. Ownership is borrowed here.
    """
    if enabled is not True:
        return lambda local, peer, remaining: False
    if (type(profile) is not LocalChatProfile or type(manifest) is not WindowsExecutableManifest
            or type(run) is not OwnedWindowsServiceRun or not callable(admit_owned_peer)):
        raise ValueError("Windows service admission requires a profile, manifest, owned run, and owner port")
    pinned = LocalChatProfile.model_validate(dict(profile.__dict__))
    path, version, digest = manifest.image_path, manifest.engine_version, manifest.engine_sha256
    if (not _local_image_path(path) or type(version) is not str or version != pinned.engine_version
            or type(digest) is not str or digest != pinned.engine_sha256):
        raise ValueError("Windows executable manifest does not match the local chat profile")
    run_id, handle, service_pid, creation = run.run_id, run.process_handle, run.process_id, run.creation_filetime
    if (type(run_id) is not UUID or not run_id.int
            or type(handle) is not int or not 0 < handle < 1 << (8 * ctypes.sizeof(wintypes.HANDLE))
            or type(service_pid) is not int or not 0 < service_pid <= 0xFFFFFFFF
            or type(creation) is not int or not 0 < creation <= 0xFFFFFFFFFFFFFFFF):
        raise ValueError("Invalid caller-owned Windows run identity")
    run_id_value = run_id.int

    def admit(local: SocketAddress, peer: SocketAddress, remaining: float) -> bool:
        if (sys.platform != "win32" or not _endpoint(local) or local == _PEER
                or not _endpoint(peer) or peer != _PEER
                or type(remaining) not in (int, float) or not 0 < remaining <= 300):
            return False
        client_pid = os.getpid()
        if client_pid == service_pid:
            return False
        deadline = time.monotonic() + remaining

        def owner_admits() -> bool:
            budget = deadline - time.monotonic()
            return budget > 0 and admit_owned_peer(
                OwnedWindowsServiceRun(UUID(int=run_id_value), handle, service_pid, creation),
                WindowsExecutableManifest(path, version, digest), local, peer, budget,
            ) is True

        try:
            if not owner_admits() or time.monotonic() >= deadline:
                return False
            native = _WindowsIdentity()
            if time.monotonic() >= deadline or native.process(handle) != (service_pid, creation, path):
                return False
            if time.monotonic() >= deadline or not _bound_tcp_pair(native.tcp_table(), local[1], client_pid, service_pid):
                return False
            return (owner_admits() and time.monotonic() < deadline and native.running(handle)
                    and time.monotonic() < deadline)
        except Exception:
            return False

    return admit

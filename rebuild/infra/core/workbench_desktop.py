"""Managed Windows Workbench viewer. The release launcher supplies the trusted pin."""
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
from hashlib import sha256
import os
from pathlib import Path
import re
import secrets
import subprocess
import time

from infra.core import install_profile as profile
from infra.core.install_profile import need

VIEWER = "omniforge-workbench-desktop.exe"
_PREFIX = "Local\\OmniForge.Workbench.Desktop.v1."
_ENV = frozenset(("SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "USERPROFILE",
                  "LOCALAPPDATA", "APPDATA", "TEMP", "TMP"))
_BUSY = "desktop_busy"
_FAILED = "desktop_unconfirmed"
_LIMIT = 256 << 20


class _Windows:
    """Only kernel handles. A focus request never starts a process or connects to a port."""

    def __init__(self):
        need(os.name == "nt", "windows_required")
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        handle, word, boolean, name = wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR
        for method, result, inputs in (
            ("CreateMutexW", handle, [ctypes.c_void_p, boolean, name]),
            ("OpenMutexW", handle, [word, boolean, name]),
            ("OpenEventW", handle, [word, boolean, name]),
            ("SetEvent", boolean, [handle]),
            ("CloseHandle", boolean, [handle]),
            ("GetDriveTypeW", wintypes.UINT, [name]),
            ("CreateFileW", handle, [name, word, word, ctypes.c_void_p, word, word, handle]),
        ):
            function = getattr(kernel, method)
            function.argtypes, function.restype = inputs, result
        self.kernel = kernel

    def local(self, root):
        profile.local(root)
        # Check from the drive down before resolving a possibly redirected path.
        need(self.kernel.GetDriveTypeW(root.anchor) == 3, "invalid_root")  # DRIVE_FIXED
        for folder in (*reversed(root.parents), root):
            profile.node(folder, directory=True)

    def _close(self, handle):
        need(self.kernel.CloseHandle(handle), _FAILED)

    @contextmanager
    def claim(self, name):
        # Rust's Owner mutex is an existence marker too. No caller waits on or
        # takes ownership of another process's mutex.
        ctypes.set_last_error(0)
        handle = self.kernel.CreateMutexW(None, False, _PREFIX + name)
        existing = ctypes.get_last_error() == 183  # ERROR_ALREADY_EXISTS
        need(handle, _FAILED)
        try:
            yield not existing
        finally:
            self._close(handle)

    @contextmanager
    def _open(self, name, *, event=False):
        if event:
            handle = self.kernel.OpenEventW(0x0002, False, _PREFIX + name)  # EVENT_MODIFY_STATE
        else:
            handle = self.kernel.OpenMutexW(0x00100000, False, _PREFIX + name)  # SYNCHRONIZE
        if not handle:
            need(ctypes.get_last_error() == 2, _BUSY)  # ERROR_FILE_NOT_FOUND
        try:
            yield handle
        finally:
            if handle:
                self._close(handle)

    def empty(self, port):
        with self._open("Owner") as owner, self._open(f"Focus.{port}", event=True) as event:
            need(not owner and not event, _BUSY)

    def focus(self, marker, port):
        with self._open(marker) as session, self._open("Owner") as owner:
            need(session and owner, _BUSY)
            with self._open(f"Focus.{port}", event=True) as event:
                need(event and self.kernel.SetEvent(event), _BUSY)

    @contextmanager
    def reader(self, path):
        import msvcrt

        # GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT.
        # No write/delete sharing from verification through process creation.
        handle = self.kernel.CreateFileW(str(path), 0x80000000, 1, None, 3, 0x00200000, None)
        need(handle and handle != ctypes.c_void_p(-1).value, "wrong_binary")
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            self._close(handle)
            raise
        with os.fdopen(fd, "rb") as stream:
            yield stream


def _installation(root, ports):
    from infra.core import workbench_backup
    ids = workbench_backup._profile(root, ports)
    pending = root / "restore.pending"
    need(not pending.exists() and not pending.is_symlink(), "incomplete_restore")
    info = profile.node(root, directory=True)
    return ids, info.st_dev, info.st_ino


@contextmanager
def _pinned(viewer, expected, ports, windows):
    from infra.core import workbench_backup
    length = workbench_backup._file(viewer, ports)
    need(0 < length <= _LIMIT, "wrong_binary")
    with windows.reader(viewer) as binary:
        opened = os.fstat(binary.fileno())

        def validate():
            need(os.path.samestat(opened, profile.node(viewer))
                 and workbench_backup._file(viewer, ports) == length, "wrong_binary")

        validate()
        remaining = length
        digest = sha256()
        while remaining:
            chunk = binary.read(min(remaining, 1 << 20))
            need(chunk, "wrong_binary")
            remaining -= len(chunk)
            digest.update(chunk)
        need(not binary.read(1) and digest.hexdigest() == expected, "wrong_binary")
        validate()
        yield validate


def _live(go, server):
    need(go.poll() is None and server.started and not server.should_exit and not server.force_exit
         and len(server.servers) == 1 and server.servers[0].is_serving(), "desktop_service_lost")


def _viewer(path, port, go, server, ticket, ports):
    from infra.core import personal
    env = {k: v for k, v in os.environ.items() if k.upper() in _ENV}
    _live(go, server)
    started = time.monotonic()
    child = subprocess.Popen(
        [str(path), f"http://127.0.0.1:{port}/"], cwd=path.parent, env=env, shell=False,
        close_fds=True, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NO_WINDOW)

    def stop_viewer():
        try:
            child.stdin.close()
        except BrokenPipeError:
            pass
        finally:
            # Only the child handle returned by this invocation may be stopped.
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)
                    raise profile.ProfileError("desktop_forced_stop") from None

    with personal._managed("Desktop process", stop_viewer, enabled=True):
        personal._report(f"Viewer process spawned in {time.monotonic()-started:.3f} s")
        child.stdin.write(ticket.encode("ascii"))
        child.stdin.flush()
        personal._launch_elapsed(ports, "Viewer launch ticket sent")
        while child.poll() is None:
            _live(go, server)
            time.sleep(0.2)
        _live(go, server)
        need(child.returncode == 0, {
            2: "desktop_invocation_refused", 3: "desktop_runtime_unavailable", 4: _BUSY, 5: _BUSY
        }.get(child.returncode, _FAILED))


def launch(root, ports, viewer_path, expected_sha256, *, port=8827):
    """Return 0 after verified shutdown, 5 after a focus signal, otherwise raise ProfileError."""
    from infra.core import personal
    try:
        need(isinstance(root, Path) and isinstance(viewer_path, Path)
             and viewer_path == root / VIEWER and type(expected_sha256) is str
             and re.fullmatch("[0-9a-f]{64}", expected_sha256), "wrong_binary")
        need(type(port) is int and 1024 <= port <= 65535
             and port not in (8787, 8788, 8797, 8798, 8807, 8808, 8817, 8818), "reserved_port")
        windows = _Windows()
        windows.local(root)
        installation = _installation(root, ports)
        marker = "Session." + profile.digest(["viewer-v1", installation, port, expected_sha256])
        with _pinned(viewer_path, expected_sha256, ports, windows) as validate:
            personal._launch_elapsed(ports, "Desktop installation and viewer pin verified")
            with windows.claim("Launcher") as first:
                if not first:
                    windows.focus(marker, port)
                    personal._report("Requested focus for the existing Workbench window.")
                    return 5
                windows.empty(port)
                # application owns the lock, port preflight, both databases,
                # core and exact Workbench readiness check for the Go process.
                with personal.application(root, ports, port, workbench_mode=True) as (go, server):
                    need(_installation(root, ports) == installation, "wrong_profile")
                    validate()
                    windows.empty(port)
                    with windows.claim(marker) as unique:
                        need(unique, _BUSY)
                        ticket = secrets.token_hex(16)
                        with windows.claim(f"Supervised.{port}.{ticket}") as granted:
                            need(granted, _BUSY)
                            personal._launch_elapsed(ports, "Desktop session and supervision granted")
                            _viewer(viewer_path, port, go, server, ticket, ports)
        return 0
    except profile.ProfileError:
        raise
    except KeyboardInterrupt:
        raise profile.ProfileError("desktop_interrupted") from None
    except Exception:
        raise profile.ProfileError(_FAILED) from None

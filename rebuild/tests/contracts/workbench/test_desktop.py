"""In-memory Windows handles, synthetic installation metadata and fake child processes."""
from contextlib import contextmanager, redirect_stderr
from hashlib import sha256
from io import BytesIO, StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from infra.core import personal, workbench_backup, workbench_desktop as desktop
from infra.core.install_profile import ProfileError, need

ROOT = Path("C:/synthetic/workbench")
EXE = ROOT / desktop.VIEWER
BINARY = b"fixture viewer"
HASH = sha256(BINARY).hexdigest()


class Kernel:
    def __init__(self):
        self.names = {}
        self.error = 0
        self.signals = []
        self.closed = []

    def CreateMutexW(self, security, owner, name):
        self.error = 183 if name in self.names else 0
        self.names[name] = self.names.get(name, 0) + 1
        return name

    def OpenMutexW(self, rights, inherit, name):
        if name not in self.names:
            self.error = 2
            return None
        self.names[name] += 1
        return name

    OpenEventW = OpenMutexW

    def SetEvent(self, handle):
        self.signals.append(handle)
        return True

    def CloseHandle(self, handle):
        self.names[handle] -= 1
        if not self.names[handle]:
            del self.names[handle]
        self.closed.append(handle)
        return True


class Binary(BytesIO):
    def fileno(self):
        return -1  # Only the fake fstat may inspect this.


class Launcher(TestCase):
    def setUp(self):
        fake = object.__new__(desktop._Windows)
        self.kernel = fake.kernel = Kernel()
        self.windows = fake
        self.ports = Mock()
        self.ids = {"core": "core-id", "history": "history-id", "principal_id": "synthetic"}
        self.metadata = SimpleNamespace(st_dev=7, st_ino=101, st_nlink=1, st_size=len(BINARY))
        self.pending = False
        self.go, self.child, self.server = Mock(), Mock(), Mock()
        self.go.poll.return_value = None
        self.server.started = True
        self.server.should_exit = self.server.force_exit = False
        self.server.servers = [Mock()]
        self.server.servers[0].is_serving.return_value = True
        self.child.poll.return_value = self.child.returncode = 0
        self.closed = False
        fake.local = Mock()
        fake.reader = Mock(side_effect=lambda _: Binary(BINARY))
        self.enterContext(patch.object(desktop, "_Windows", return_value=fake))
        self.enterContext(patch.object(desktop.ctypes, "get_last_error", lambda: self.kernel.error, create=True))
        self.enterContext(patch.object(desktop.ctypes, "set_last_error", lambda code: None, create=True))
        self.enterContext(patch.object(desktop.os, "fstat", return_value=self.metadata))
        self.enterContext(patch.object(desktop.os, "environ", {
            "TEMP": "temporary", "SYSTEMROOT": "system", "WEBVIEW2_USER_DATA_FOLDER": "private",
            "OMNIFORGE_CORE_PAIRING_FILE": "private", "ARTEX_PG_DSN": "private", "PATH": "untrusted",
            "TAURI_CONFIG": "private", "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS": "private"}))
        self.enterContext(patch.object(desktop.profile, "node", return_value=self.metadata))
        self.enterContext(patch.object(Path, "exists", side_effect=lambda: self.pending))
        self.enterContext(patch.object(Path, "is_symlink", return_value=False))
        self.root_check = self.enterContext(patch.object(workbench_backup, "_profile", return_value=self.ids))
        self.app = self.enterContext(patch.object(personal, "application", side_effect=self.managed))
        self.enterContext(patch.object(desktop.subprocess, "CREATE_NO_WINDOW", 0x08000000, create=True))
        self.spawn = self.enterContext(patch.object(desktop.subprocess, "Popen", return_value=self.child))
        self.pause = self.enterContext(patch.object(desktop.time, "sleep"))

    @contextmanager
    def managed(self, root, ports, port, *, workbench_mode):
        need(workbench_mode is True and root == ROOT and ports == self.ports)
        try:
            yield self.go, self.server
        finally:
            self.closed = True

    def launch(self, path=EXE, digest=HASH, *, port=8827):
        return desktop.launch(ROOT, self.ports, path, digest, port=port)

    def refused(self, code, *args, **kwargs):
        with self.assertRaises(ProfileError) as failure:
            self.launch(*args, **kwargs)
        self.assertEqual(failure.exception.code, code)

    def test_private_launch_and_owned_shutdown(self):
        self.child.poll.side_effect = [None, 0, 0]
        self.assertEqual(self.launch(port=49325), 0)
        self.app.assert_called_once_with(ROOT, self.ports, 49325, workbench_mode=True)
        self.assertEqual(self.spawn.call_args.args, ([str(EXE), "http://127.0.0.1:49325/"],))
        kw = self.spawn.call_args.kwargs
        self.assertEqual(kw["env"], {"TEMP": "temporary", "SYSTEMROOT": "system"})
        self.assertEqual(kw["cwd"], ROOT)
        self.assertTrue(kw["close_fds"] and not kw["shell"])
        self.assertTrue(all(kw[stream] == desktop.subprocess.DEVNULL for stream in ("stdout", "stderr")))
        self.assertEqual(kw["stdin"], desktop.subprocess.PIPE)
        self.assertRegex(self.child.stdin.write.call_args.args[0], b"^[0-9a-f]{32}$")
        self.child.stdin.flush.assert_called_once()
        self.child.stdin.close.assert_called_once()
        self.assertTrue(self.closed)
        self.assertFalse(self.kernel.names)
        self.assertGreaterEqual(self.root_check.call_count, 2)
        self.ports.private.assert_called_with(EXE)
        self.child.terminate.assert_not_called()

    def test_same_instance_signals_only_matching_port(self):
        def running():
            owner = desktop._PREFIX + "Owner"
            event = desktop._PREFIX + "Focus.8827"
            self.kernel.names.update({owner: 1, event: 1})
            self.child.poll.side_effect = None
            try:
                self.assertEqual(self.launch(), 5)
                self.refused("desktop_busy", port=8828)
                self.root_check.return_value = {**self.ids, "core": "other-profile"}
                self.refused("desktop_busy")
                self.assertEqual(self.kernel.signals, [event])
            finally:
                self.kernel.CloseHandle(event)
                self.kernel.CloseHandle(owner)
            return 0

        self.child.poll.side_effect = running
        self.assertEqual(self.launch(), 0)
        self.spawn.assert_called_once()
        self.app.assert_called_once()
        self.assertFalse(self.kernel.names)

    def test_unmatched_or_starting_viewer_is_never_adopted(self):
        for suffix in ("Launcher", "Owner", "Focus.8827"):
            with self.windows.claim(suffix):
                self.refused("desktop_busy")
        self.assertFalse(self.kernel.signals)
        self.app.assert_not_called()
        self.spawn.assert_not_called()

    def test_invalid_ports_paths_and_pins_are_refused_before_startup(self):
        for port in (True, 1023, 8818, 65536, "8827"):
            self.refused("reserved_port", port=port)
        self.refused("wrong_binary", ROOT / "other.exe")
        for pin in (None, "", HASH.upper(), "a" * 64):
            self.refused("wrong_binary", digest=pin)
        self.metadata.st_nlink = 2
        self.refused("shared_file")
        self.metadata.st_nlink = 1
        self.ports.private.side_effect = ProfileError("acl_unconfirmed")
        self.refused("acl_unconfirmed")
        self.app.assert_not_called()
        self.spawn.assert_not_called()

    def test_incomplete_restore_or_changed_installation(self):
        self.pending = True
        self.refused("incomplete_restore")
        self.app.assert_not_called()
        self.pending = False
        self.root_check.side_effect = [self.ids, {**self.ids, "core": "replacement"}]
        self.refused("wrong_profile")
        self.assertTrue(self.closed)
        self.spawn.assert_not_called()

    def test_no_browser_or_viewer_fallback_on_failed_readiness_or_busy_port(self):
        self.server.servers[0].is_serving.return_value = False
        self.refused("desktop_service_lost")
        self.assertTrue(self.closed)
        self.app.side_effect = ProfileError("port_unavailable")
        self.refused("port_unavailable")
        self.spawn.assert_not_called()
        self.assertFalse(self.kernel.names)

    def test_server_loss_stops_only_owned_child(self):
        self.go.poll.side_effect = [None, 1]
        self.child.poll.return_value = None
        self.refused("desktop_service_lost")
        self.child.terminate.assert_called_once()
        self.child.wait.assert_called_once_with(timeout=5)
        self.go.terminate.assert_not_called()
        self.assertTrue(self.closed)
        self.assertFalse(self.kernel.names)

    def test_delayed_viewer_stop_preserves_service_loss(self):
        self.go.poll.side_effect = [None, 1]
        self.child.poll.return_value = None
        self.child.wait.side_effect = [desktop.subprocess.TimeoutExpired("private", 5), 1]
        with redirect_stderr(StringIO()) as errors:
            self.refused("desktop_service_lost")
        self.assertIn("desktop_forced_stop", errors.getvalue())
        self.assertNotIn("private", errors.getvalue())
        self.child.kill.assert_called_once()
        self.assertTrue(self.closed)
        self.assertFalse(self.kernel.names)

    def test_failure_cleanup_and_redaction(self):
        self.spawn.side_effect = OSError("private details")
        self.refused("desktop_unconfirmed")
        self.assertTrue(self.closed)
        self.assertFalse(self.kernel.names)
        self.spawn.side_effect = None
        for rc, code in ((2, "desktop_invocation_refused"), (3, "desktop_runtime_unavailable"),
                         (4, "desktop_busy"), (5, "desktop_busy"), (9, "desktop_unconfirmed")):
            self.child.poll.return_value = self.child.returncode = rc
            self.refused(code)
        self.assertFalse(self.kernel.names)

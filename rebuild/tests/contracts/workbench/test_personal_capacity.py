from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from infra.core import install_profile as profile, personal_rehearsal as controls
from services.api.workbench import release


class Capacity(unittest.TestCase):
    def test_consent_only_if_projected_recovery_is_short(self):
        from infra.core.workbench_release import confirm_backup
        with patch("builtins.input", side_effect=["", "primary", "BACKUP"]) as prompt:
            self.assertTrue(confirm_backup(True))
            prompt.assert_not_called()
            self.assertFalse(confirm_backup(False))
            self.assertFalse(confirm_backup(False))
            self.assertTrue(confirm_backup(False))

    def reserve(self, mode, windows, engine):
        ports = SimpleNamespace(docker_call=lambda _: f"dev 0 0 {engine // 1024} 0 /".encode())
        image = dict(Id=profile.IMAGE, Os="linux", Architecture="amd64")
        with patch.object(controls.backup, "_local"), patch.object(profile, "node"), \
                patch.object(profile, "one", return_value=image), \
                patch.object(controls.shutil, "disk_usage", return_value=SimpleNamespace(free=windows)):
            return controls.reserve(Path("."), ports, mode=mode)

    def test_windows_and_engine_boundaries(self):
        for mode in ("backup", "offline-save", "restore", "offline-open"):
            restoring = mode in ("restore", "offline-open")
            windows = (62080 if restoring else 22400) << 20
            engine = (40960 if restoring else 1280) << 20
            for dw, de in [(-1, 0), (0, -1024)]:
                with self.assertRaises(profile.ProfileError) as failure:
                    self.reserve(mode, windows + dw, engine + de)
                self.assertEqual(failure.exception.code, "insufficient_space")
            for delta in (0, 1024):
                self.assertEqual(self.reserve(mode, windows + delta, engine + delta), restoring)

    def test_audited_shortfall_visible_before_backup(self):
        free = 47820
        self.assertFalse(self.reserve("backup", free << 20, 50 << 30))
        result = release.project(None, None, {"free_mib": free}, None, None)
        self.assertIn("60.625 GiB", result.next_action)
        self.assertIn("14,260 MiB", result.next_action)
        self.assertNotIn("Local backup", result.next_action)
        lines = controls.capacity_report({"Windows": free << 20, "Engine": 39 << 30}, "restore")
        self.assertIn("1,073,741,824 bytes short", lines[1])

    def test_projected_backup_reserves_retained_archive(self):
        threshold = (62080 << 20) + (16 << 30)
        for delta in (-1, 0, 1):
            self.assertEqual(self.reserve("backup", threshold + delta, 40 << 30), delta >= 0)
        self.assertFalse(self.reserve("backup", 62080 << 20, 40 << 30))

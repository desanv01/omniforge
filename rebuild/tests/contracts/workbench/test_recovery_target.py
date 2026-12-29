from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from infra.core import install_profile as profile, recovery_target as target, release_gate


class RecoveryTarget(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        self.home, self.other, self.engine = (base / k for k in ("home", "other", "engine"))
        for item in (self.home, self.other, self.engine):
            item.mkdir()
        self.key = "f"*32
        self.dest = self.other / (target.PREFIX + self.key)
        self.volumes = {self.home: "home", self.other: "target", self.engine: "engine"}
        self.enterContext(patch.object(target.controls, "_volume", side_effect=self.volumes.__getitem__))

    def test_menu_is_exhaustive_and_cannot_pass_arguments(self):
        self.assertEqual(len(release_gate.ACTIONS), len(release_gate.LABELS))
        with patch("builtins.print"):
            for i, action in enumerate(release_gate.ACTIONS, 1):
                with patch("builtins.input", return_value=str(i)):
                    self.assertEqual(release_gate.menu(), action)
            with patch("builtins.input", return_value=""):
                self.assertIsNone(release_gate.menu())
            with patch("builtins.input", return_value="2 --profile"):
                with self.assertRaises(release_gate.Blocked):
                    release_gate.menu()

    def test_handles(self):
        self.assertEqual(target.select(self.home, self.key).parent, self.home)
        self.assertEqual(target.select(self.home, "primary", primary=True).parent, self.home)
        for key in ("primary", "../"+self.key, "D:/"+self.key, "D:"+self.key+"a", "NONE", "X:../"):
            with self.assertRaises(profile.ProfileError):
                target.select(self.home, key)
        with patch.object(target, "drive_root", return_value=self.other):
            self.assertEqual(target.select(self.home, "D:"+self.key), self.dest)
            self.volumes[self.other] = "home"
            with self.assertRaises(profile.ProfileError):
                target.select(self.home, "D:"+self.key)

    def test_capacity_drop_and_replaced_volume_fail_before_prepare(self):
        space = SimpleNamespace(free=40 << 30)
        with patch.object(target.controls, "reserve") as reserve, patch.object(target.shutil, "disk_usage", return_value=space):
            check = target.restoration(self.home, self.dest, self.engine, object(), "restore")
            self.assertEqual(reserve.call_args.args[0], self.other)
            space.free -= 1
            with self.assertRaises(profile.ProfileError) as failure:
                check()
            self.assertEqual(failure.exception.code, "backing_volume_short")
            space.free += 1
            self.volumes[self.other] = "different"
            with self.assertRaises(profile.ProfileError) as failure:
                check()
            self.assertEqual(failure.exception.code, "volume_changed")
            self.assertFalse(self.dest.exists())

    def test_key_must_be_separate_from_source_destination_and_archive(self):
        target.controls.separate_key(self.home, self.engine, self.other)
        for alias in ("home", "target"):
            self.volumes[self.engine] = alias
            with self.assertRaises(profile.ProfileError) as failure:
                target.controls.separate_key(self.home, self.engine, self.other)
            self.assertEqual(failure.exception.code, "separate_volume_required")

    def test_probe_time_drive_swap_and_destination_creation(self):
        with patch.object(target.controls, "reserve") as reserve:
            check = target.restoration(self.home, self.dest, self.other, object(), "restore")
            reserve.side_effect = lambda *a, **kw: self.volumes.update({self.other: "changed"})
            with self.assertRaises(profile.ProfileError) as failure:
                check()
            self.assertEqual(failure.exception.code, "volume_changed")
            self.volumes[self.other] = "target"
            reserve.side_effect = lambda *a, **kw: self.dest.mkdir()
            with self.assertRaises(profile.ProfileError):
                check()

    def test_shared_volume_and_occupied_target(self):
        with patch.object(target.controls, "reserve") as reserve, patch.object(target.shutil, "disk_usage", side_effect=AssertionError):
            check = target.restoration(self.home, self.dest, self.other, object(), "offline-open")
            check()
            self.assertEqual(reserve.call_count, 2)
            self.dest.mkdir()
            with self.assertRaises(profile.ProfileError):
                check()
            self.assertEqual(list(self.dest.iterdir()), [])

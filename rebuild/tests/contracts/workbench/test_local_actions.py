from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from infra.core import personal_rehearsal as ctl
from infra.core import install_profile as profile


class LocalActions(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()

    def test_isolated_attempt_and_explicit_resume(self):
        first = self.home / "first"
        first.mkdir()
        self.assertIsNone(ctl._sample(first, pause=True, resume=False))
        second = self.home / "second"
        second.mkdir()
        expected = ctl._sample(second, pause=False, resume=False)
        for _ in range(2):
            self.assertEqual(ctl._sample(first, pause=False, resume=True), expected)
        self.assertEqual(expected, dict(converted=11, archived=4, excluded=1, unsupported=0, conflicting=0))

    def test_no_restores_on_unconfirmed_engine_space(self):
        ports = Mock()
        image = dict(Id=profile.IMAGE, Os="linux", Architecture="amd64")
        with patch.object(profile, "one", return_value=image), patch.object(ctl.shutil, "disk_usage") as disk:
            disk.return_value = SimpleNamespace(free=100 << 30)
            ports.docker_call.return_value = b"overlay 500 100 10 40% /"
            with self.assertRaises(profile.ProfileError):
                ctl.reserve(self.home, ports, mode="restore")
            ports.docker_call.return_value = b"overlay 500000000 100 400000000 5% /"
            ctl.reserve(self.home, ports, mode="restore")
            disk.return_value = SimpleNamespace(free=1 << 30)
            with self.assertRaises(profile.ProfileError):
                ctl.reserve(self.home, ports, mode="backup")

    def test_manifest_protection_binding(self):
        from uuid import uuid4
        from infra.core import workbench_backup as backup
        ids = dict(edition=backup.EDITION, principal_id=str(uuid4()), core=str(uuid4()), history=str(uuid4()))
        for offline in (False, True):
            doc = backup._manifest(ids, "2026-12-27T00:00:00+00:00", offline)
            frames = Mock()
            frames.take.return_value = profile.encoded(doc)
            self.assertEqual(backup._read_manifest(frames, offline), doc)
            with self.assertRaises(profile.ProfileError):
                backup._read_manifest(frames, not offline)

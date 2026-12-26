"""Readiness must never infer optional installation from a working database."""
import socket
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from infra.core import personal
from services.api.workbench import health


def healthy():
    return SimpleNamespace(database=SimpleNamespace(ready=True), artifacts=SimpleNamespace(ready=True))


class Workbench(TestCase):
    def test_no_endpoint_details_on_failure(self):
        def broken():
            raise RuntimeError("sensitive endpoint")

        with patch.object(health, "disk_usage", side_effect=OSError("private path")):
            result = health.snapshot(healthy, None, broken)
        states = {item.id: item.state for item in result.services}
        self.assertEqual((states["core"], states["storage"], states["history"]), ("ready", "blocked", "unavailable"))
        self.assertNotIn("sensitive", result.model_dump_json())
        self.assertNotIn("private path", result.model_dump_json())

    def test_capacity_boundary(self):
        for size in (255, 256, 257):
            with patch.object(health, "space", return_value=size):
                states = {item.id: item.state for item in health.snapshot(healthy, None, None).services}
            self.assertEqual(states["storage"], "ready" if size >= 256 else "blocked")
            self.assertEqual(states["history"], "unverified")

    def test_missing_storage_blocks_writes(self):
        with TemporaryDirectory() as root, patch.object(health, "space", return_value=512):
            (Path(root) / "blobs").mkdir()
            self.assertFalse(health.writable(Path(root)))
            (Path(root) / "staging").mkdir()
            self.assertTrue(health.writable(Path(root)))

    def test_busy_and_reserved_ports(self):
        for old in (8787, 8788, 8797, 8798, 8807, 8808, 8817, 8818):
            with self.assertRaises(personal.profile.ProfileError):
                personal.preflight(old)
        with socket.socket() as busy:
            busy.bind((personal.HOST, 0))
            busy.listen()
            with self.assertRaises(personal.profile.ProfileError):
                personal.preflight(busy.getsockname()[1])

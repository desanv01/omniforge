import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from infra.core import release_gate as gate


class Gate(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.record = dict(edition=gate.EDITION, schema=gate.SCHEMA, sequence=6, image=gate.IMAGE,
                           head="a" * 40, tree="f" * 40)
        for name in gate.REQUIRED | {gate.VIEWER, "rebuild/infra/core/module.py"}:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(json.dumps(self.record).encode())
        self.record["files"] = gate.inventory(self.root)

    def test_verify_repeated_and_missing_viewer(self):
        for _ in range(2):
            self.assertEqual(gate.verify(self.root, self.record, "browser"), "a" * 40)
        (self.root / gate.VIEWER).unlink()
        gate.verify(self.root, self.record, "browser")
        with self.assertRaises(gate.Blocked):
            gate.verify(self.root, self.record, "desktop")

    def test_parallel_reader_failure_cannot_be_ignored(self):
        original = gate.hashlib.file_digest
        def fail_one(file, algorithm):
            if Path(file.name).name == "module.py":
                raise OSError("interrupted inventory")
            return original(file, algorithm)
        with patch.object(gate.hashlib, "file_digest", fail_one):
            with self.assertRaises(OSError):
                gate.verify(self.root, self.record, "browser")
        self.assertEqual(gate.inventory(self.root), self.record["files"])

    def test_runtime_rechecks_every_file_after_replacement(self):
        from infra.core import workbench_release as runtime
        with patch.object(runtime, "HERE", self.root), patch.object(runtime, "CORE", self.root / "rebuild"), \
                patch.object(runtime, "inventory", return_value=self.record["files"]):
            runtime.check_runtime(True)
            (self.root / "rebuild/infra/core/module.py").write_bytes(b"replaced")
            with self.assertRaises(SystemExit):
                runtime.check_runtime(True)

    def test_changed_launcher_or_unexpected_module(self):
        for name in ("launch.py", "rebuild/infra/core/shadow.py"):
            path = self.root / name
            original = path.read_bytes() if path.exists() else None
            path.write_bytes(b"bad")
            with self.assertRaises(gate.Blocked):
                gate.verify(self.root, self.record, "verify")
            if original:
                path.write_bytes(original)

    def test_old_release_or_wrong_target(self):
        for change in [dict(sequence=5), dict(image="other"), dict(schema="0018"), dict(edition="other")]:
            with self.assertRaises(gate.Blocked):
                gate.verify(self.root, {**self.record, **change}, "browser")
        with self.assertRaises(gate.Blocked):
            gate.compatible("paired", gate.SCHEMA, destination="active")
        with self.assertRaises(gate.Blocked):
            gate.compatible("history", "unknown")
        self.assertEqual(gate.compatible("case", "v5"), "preview-then-import")

    def test_no_resolution_before_reparse_check(self):
        regular = gate._regular

        def check(path):
            if path == self.root:
                raise gate.Blocked("redirect")
            return regular(path)

        with patch.object(gate, "_regular", check), patch.object(Path, "resolve", side_effect=AssertionError):
            with self.assertRaisesRegex(gate.Blocked, "redirect"):
                gate.inventory(self.root)

    def test_separate_volumes(self):
        self.assertEqual(gate.capacity({"os": (25, [4, 6, 6, 2, 2]), "other": (2, [1])}),
                         {"os": 25, "other": 2})
        for inputs in ({}, {"os": (24, [20])}, {"os": (100, [5]), "archive": (1, [1])}):
            with self.assertRaises(gate.Blocked):
                gate.capacity(inputs)

    def test_prerequisites(self):
        inputs = dict(python=(3, 11), windows=True, engine=True, image=gate.IMAGE, port_free=True,
                      stopped=True, viewer=False, browser=True, desktop=False)
        self.assertEqual(gate.host(**inputs), "browser")
        for key in ("port_free", "stopped", "windows", "browser", "desktop", "engine", "viewer"):
            with self.assertRaises(gate.Blocked):
                gate.host(**{**inputs, key: "unknown"})
        for key in ("windows", "engine", "port_free", "stopped", "browser", "python", "image", "desktop"):
            with self.assertRaises(gate.Blocked):
                gate.host(**{**inputs, key: not inputs[key]})

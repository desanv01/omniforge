"""Prepared focused checks for the disposable adapter and failure boundaries."""
import asyncio
from contextlib import redirect_stdout
import io
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from fastapi.testclient import TestClient

from services.api.app import create_app
from services.api import evidence_import as imports
from services.api.errors import Problem
from infra.core import reconcile as recovery


class DurableImportContract(unittest.TestCase):
    def test_default_gate_precedes_db_auth_and_body(self):
        app = create_app()
        with TestClient(app) as client:
            result = client.post(f"/api/v1/cases/{uuid4()}/imports")
        self.assertEqual(result.status_code, 503)
        self.assertEqual(result.json()["code"], "import_fixture_unavailable")
        self.assertIsNone(app.state.engine)

    def test_missing_or_malformed_activation_never_selects_engine(self):
        engine = Mock(side_effect=AssertionError("Unexpected DB access"))
        service = imports.ImportService(SimpleNamespace(), engine)

        async def check():
            await service.activate(None)
            await service.activate(Path.cwd() / "absent-import-manifest.json")

        with patch.dict(imports.os.environ, {}, clear=True):
            asyncio.run(check())
        engine.assert_not_called()
        self.assertIsNone(service.activation)

    def test_targeted_operator_invalid_activation_precedes_engine(self):
        with patch.object(recovery.Settings, "from_env", return_value=SimpleNamespace()), \
                patch.object(recovery, "engine_for", side_effect=AssertionError("Unexpected DB access")) as engine, \
                patch.dict(imports.os.environ, {}, clear=True), redirect_stdout(io.StringIO()) as output:
            result = recovery.main(["--import-principal", str(uuid4()), "--import-case", str(uuid4()),
                                    "--import-key-stdin", "--import-fixture-manifest", "absent-import-manifest.json"])
        self.assertEqual(result, 1)
        self.assertIn('"code": "import_fixture_unavailable"', output.getvalue())
        engine.assert_not_called()

    def test_allocations_persist_without_reuse_across_activation_objects(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            if imports.os.name != "nt":
                root.chmod(0o700)
            for name in (imports.BUDGET, "staging", "blobs"):
                (root / name).mkdir()
            first = imports.Activation(root, root / imports.MANIFEST, "1", "a" * 64)
            restarted = imports.Activation(root, root / imports.MANIFEST, "1", "a" * 64)
            self.assertEqual(imports.reserve_slot(first), "00")
            operation = uuid4()
            paths = {imports.reserve_copy(restarted, "00", operation, "original") for _ in range(4)}
            self.assertEqual(len(paths), 4)
            with self.assertRaises(Problem) as caught:
                imports.reserve_copy(first, "00", operation, "original")
            self.assertEqual(caught.exception.code, "import_publication_budget_exhausted")
            for slot in imports.SLOTS[1:]:
                self.assertEqual(imports.reserve_slot(restarted), slot)
            with self.assertRaises(Problem) as caught:
                imports.reserve_slot(first)
            self.assertEqual(caught.exception.code, "import_fixture_budget_exhausted")


class DurableAsyncContract(unittest.IsolatedAsyncioTestCase):
    async def test_adapter_deadline_does_not_drain(self):
        timeout = asyncio.timeout
        count = 0

        async def receive():
            nonlocal count
            count += 1
            await asyncio.sleep(1)

        with patch.object(imports.asyncio, "timeout", side_effect=lambda seconds: timeout(0)), self.assertRaises(Problem) as caught:
            await imports.receive_body(SimpleNamespace(receive=receive), 20, None)
        self.assertEqual(caught.exception.code, "import_receive_timeout")
        self.assertEqual(count, 1)

    async def test_adapter_stops_at_excess_frame_and_does_not_drain(self):
        count = 0

        async def receive():
            nonlocal count
            count += 1
            return {"type": "http.request", "body": b"x", "more_body": True}

        with patch.object(imports, "MAX_FRAMES", 2), self.assertRaises(Problem) as caught:
            await imports.receive_body(SimpleNamespace(receive=receive), 20, None)
        self.assertEqual(caught.exception.code, "import_frame_limit")
        self.assertEqual(count, 3)

    async def test_adapter_refuses_short_body_and_disconnect(self):
        for event, length in (({"type": "http.request", "body": b"a"}, 2), ({"type": "http.disconnect"}, None)):
            async def receive():
                return event
            with self.assertRaises(Problem) as caught:
                await imports.receive_body(SimpleNamespace(receive=receive), 20, length)
            self.assertEqual(caught.exception.code, "invalid_import_body")

    async def test_cancelled_waiter_retains_slot_until_thread_completion(self):
        service = imports.ImportService(None, None)
        service.activation = Mock()
        worker_started = asyncio.Event()
        worker_release = asyncio.Event()

        async def held_work(*args, **kwargs):
            worker_started.set()
            await worker_release.wait()

        with patch.object(imports, "run_in_threadpool", side_effect=held_work):
            service.acquire()
            work = service.submit(lambda: None)

            async def waiter():
                try:
                    await asyncio.shield(work)
                finally:
                    service.release(work)

            task = asyncio.create_task(waiter())
            await asyncio.wait_for(worker_started.wait(), 1)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            self.assertEqual(service.slots, 1)
            self.assertFalse(work.cancelled())
            worker_release.set()
            await asyncio.wait_for(work, 1)
            await asyncio.sleep(0)
            self.assertEqual(service.slots, 0)
            await service.close()

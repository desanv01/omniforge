"""Prepared disposable ASGI/PostgreSQL/blob proof. Run only after Main releases it."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Event
import time
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from services.api import evidence, evidence_import as imports, import_core
from services.api.app import create_app
from services.api.db import engine_for
from services.api.settings import Settings
from tests.integration.core.provider_diagnostics import seed_original_baseline
from tests.integration.core.worker_authority import schema_projection, snapshot


MODULE = "tests.integration.core.durable_import"
CSV = b'name,value\r\n"caf\xc3\xa9",001\r\n'
TIME = 5


def fixture():
    manifest_value = os.environ.get("OMNIFORGE_IMPORT_FIXTURE_MANIFEST")
    variant = os.environ.get("OMNIFORGE_IMPORT_PROOF")
    if not manifest_value or variant not in ("functional", "budget"):
        raise RuntimeError("Explicit disposable import proof selection required")
    manifest = Path(manifest_value)
    settings = Settings(f"postgresql+psycopg://{imports.OWNER}:ephemeral-import-ci-only@127.0.0.1:5432/{imports.DATABASE}",
                        manifest.parent)
    return settings, manifest, imports.Activation.load(manifest, settings)


def child(mode, args):
    settings, manifest, activation = fixture()
    if mode == "last-slot":
        label, principal, case = args
        if os.environ["OMNIFORGE_IMPORT_PROOF"] != "budget" or label not in ("a", "b"):
            return 1
        principal, case = UUID(principal), UUID(case)
        root = activation.root / "proof-control"
        if root.is_symlink() or root.resolve(strict=True) != root or not root.is_dir():
            return 1
        reserve = imports.reserve_slot

        def together(active):
            with (root / label).open("xb"):
                pass
            deadline = time.monotonic() + TIME
            peer = root / ("b" if label == "a" else "a")
            while not peer.is_file():
                if time.monotonic() >= deadline:
                    raise AssertionError("Process barrier expired")
                time.sleep(.01)
            return reserve(active)

        with patch.object(imports, "reserve_slot", side_effect=together):
            with TestClient(create_app(settings, import_fixture_manifest=manifest)) as client:
                result = client.post(f"/api/v1/cases/{case}/imports?logical_name=source.csv&expected_revision=1",
                    content=CSV, headers={"Content-Type": "text/csv", "Idempotency-Key": "last-slot",
                                          "Authorization": f"Bearer public-fixture-{principal}"})
        if result.status_code == 201:
            return 0
        if result.status_code == 503 and result.json()["code"] == "import_fixture_budget_exhausted":
            return 75
        return 1
    engine = engine_for(settings)
    try:
        activation.check_database(engine)
        principal, case, key = UUID(args[0]), UUID(args[1]), args[2]
        if mode == "crash":
            publish = evidence.publish_file

            def stop_after_rename(*args, **kwargs):
                if publish(*args, **kwargs):
                    os._exit(73)
                return False

            with patch.object(evidence, "publish_file", side_effect=stop_after_rename):
                imports.complete_import(engine, activation, principal, case, key)
            return 1
        if mode in ("recover", "exhausted-copy"):
            try:
                receipt = imports.complete_import(engine, activation, principal, case, key)
            except imports.Problem as error:
                if mode == "exhausted-copy" and error.code == "import_publication_budget_exhausted":
                    return 76
                raise
            if mode == "exhausted-copy":
                return 1
            return int(receipt is None or receipt.status != "committed")
        return 1
    finally:
        engine.dispose()


def wait_advisory(engine, contender, holder, namespace):
    """Observe the exact signed bigint advisory lock and holder edge."""
    unsigned = int.from_bytes(hashlib.sha256(namespace.encode()).digest()[:8], "big")
    deadline = time.monotonic() + 2
    with engine.connect() as conn:
        while time.monotonic() < deadline:
            blocked = conn.execute(text("""SELECT EXISTS(SELECT 1 FROM pg_locks
                WHERE locktype='advisory' AND pid=:pid AND NOT granted AND classid::bigint=:high
                AND objid::bigint=:low AND objsubid=1 AND :holder=ANY(pg_blocking_pids(pid)))"""),
                {"pid": contender, "holder": holder, "high": unsigned >> 32, "low": unsigned & 0xffffffff}).scalar_one()
            if blocked:
                return True
            time.sleep(.01)
    return False


def wait_transaction(engine, contender, holder):
    deadline = time.monotonic() + 2
    with engine.connect() as conn:
        while time.monotonic() < deadline:
            if conn.execute(text("""SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=:pid AND NOT granted
                AND locktype='transactionid' AND :holder=ANY(pg_blocking_pids(pid)))"""),
                    {"pid": contender, "holder": holder}).scalar_one():
                return True
            time.sleep(.01)
    return False


def has_advisory(engine, pid, namespace):
    unsigned = int.from_bytes(hashlib.sha256(namespace.encode()).digest()[:8], "big")
    with engine.connect() as conn:
        return conn.execute(text("""SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype='advisory'
            AND pid=:pid AND granted AND classid::bigint=:high AND objid::bigint=:low AND objsubid=1)"""),
            {"pid": pid, "high": unsigned >> 32, "low": unsigned & 0xffffffff}).scalar_one()


def inventory(root):
    """Small synthetic fixture only. Hash regular files and retain relative names."""
    return {item.relative_to(root).as_posix(): (item.stat().st_size, hashlib.sha256(item.read_bytes()).hexdigest())
            for name in ("staging", "blobs") for item in (root / name).iterdir() if item.is_file() and not item.is_symlink()}


class DurableProof(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.settings, cls.manifest, cls.activation = fixture()
        cls.engine = engine_for(cls.settings)
        cls.addClassCleanup(cls.verify_sessions)
        cls.activation.check_database(cls.engine)
        cls.root = cls.activation.root
        if any(any((cls.root / name).iterdir()) for name in ("staging", "blobs", imports.BUDGET)):
            raise RuntimeError("Fresh proof root required")
        with cls.engine.begin() as conn:
            original = snapshot(conn)
            if any(original.values()):
                raise RuntimeError("Fresh proof database required")
            seed_original_baseline(conn)
            payload = b"retained legacy baseline"
            sha256 = hashlib.sha256(payload).hexdigest()
            artifact = uuid4()
            stage = str(uuid4()) + ".stage"
            (cls.root / "staging" / stage).write_bytes(payload)
            (cls.root / "blobs" / sha256).write_bytes(payload)
            case = conn.execute(text("SELECT id FROM cases ORDER BY id LIMIT 1")).scalar_one()
            conn.execute(text("INSERT INTO artifacts(id,sha256,bytes) VALUES(:id,:sha,:size)"),
                         {"id": artifact, "sha": sha256, "size": len(payload)})
            for status in ("committed", "pending"):
                conn.execute(text("""INSERT INTO artifact_associations(id,case_id,artifact_id,source_id,original_name,
                    media_type,publication_status,stage_name,imported_at) VALUES(:id,:case,:artifact,:source,
                    'baseline.txt','text/plain',:status,:stage,TIMESTAMPTZ '2099-01-01 00:00:00+00')"""),
                    {"id": uuid4(), "case": case, "artifact": artifact, "source": uuid4(), "status": status,
                     "stage": stage if status == "committed" else str(uuid4()) + ".stage"})
            # The pending preservation sentinel has no target or stage.
            missing = uuid4()
            conn.execute(text("INSERT INTO artifacts(id,sha256,bytes) VALUES(:id,:sha,1)"),
                         {"id": missing, "sha": hashlib.sha256(b"q").hexdigest()})
            conn.execute(text("UPDATE artifact_associations SET artifact_id=:id WHERE artifact_id=:old AND publication_status='pending'"),
                         {"id": missing, "old": artifact})
            cls.before = snapshot(conn)
            cls.schema = schema_projection(conn)
        cls.baseline_files = inventory(cls.root)
        cls.addClassCleanup(cls.verify_preserved)
        cls.app = create_app(cls.settings, import_fixture_manifest=cls.manifest)
        lifetime = ExitStack()
        cls.addClassCleanup(lifetime.close)
        cls.client_lifetime = lifetime
        cls.client = lifetime.enter_context(TestClient(cls.app, raise_server_exceptions=False))
        cls.addClassCleanup(cls.verify_app_settled)
        if cls.app.state.imports.activation is None:
            raise RuntimeError("Proof activation unavailable")

    @classmethod
    def verify_app_settled(cls):
        # Close explicitly before observing pool/session disposition.
        cls.client_lifetime.close()
        if cls.app.state.imports.slots or cls.app.state.imports.tasks or cls.app.state.engine.pool.checkedout():
            raise AssertionError("Import operations remain unsettled")

    @classmethod
    def verify_preserved(cls):
        with cls.engine.connect() as conn:
            after = snapshot(conn)
            if any(old - after[name] for name, old in cls.before.items()) or schema_projection(conn) != cls.schema:
                raise AssertionError("Original schema or data projections changed")
        current = inventory(cls.root)
        if any(current.get(name) != value for name, value in cls.baseline_files.items()):
            raise AssertionError("Original artifact files changed")
        if cls.engine.pool.checkedout():
            raise AssertionError("Proof connections remain unsettled")

    @classmethod
    def verify_sessions(cls):
        cls.engine.dispose()
        try:
            cls.activation.check_database(cls.engine)
            with cls.engine.connect() as conn:
                remaining = conn.execute(text("SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() "
                                              "AND usename=current_user AND pid<>pg_backend_pid()")).scalar_one()
                if remaining:
                    raise AssertionError("Other proof owner sessions remain")
        finally:
            cls.engine.dispose()

    def origin(self):
        principal, case = uuid4(), uuid4()
        token = "public-fixture-" + str(principal)
        with self.engine.begin() as conn:
            conn.execute(text("INSERT INTO principals(id,label,token_hash) VALUES(:id,'synthetic import',:hash)"),
                         {"id": principal, "hash": hashlib.sha256(token.encode()).hexdigest()})
            conn.execute(text("INSERT INTO cases(id,revision,title,objective,policy_profile_ref) VALUES(:id,1,'import fixture','','local-read-only-v1')"), {"id": case})
            conn.execute(text("INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:p,:c,true)"), {"p": principal, "c": case})
        return principal, case, token

    def post(self, origin, key, data=CSV, *, name="source.csv", mime="text/csv", revision=1, capture=None):
        _, case, token = origin
        params = {"logical_name": name, "expected_revision": revision}
        if capture is not None:
            params["captured_at"] = capture
        return self.client.post(f"/api/v1/cases/{case}/imports", params=params, content=data,
                                headers={"Authorization": "Bearer " + token, "Idempotency-Key": key, "Content-Type": mime})

    def range(self, origin, member):
        return self.client.get(f"/api/v1/artifacts/{member['id']}/ranges", params={"start_byte": 0, "end_byte": member["bytes"]},
                               headers={"Authorization": "Bearer " + origin[2]})

    def assert_code(self, response, status, code):
        self.assertEqual(response.status_code, status)
        self.assertEqual(response.json()["code"], code)

    def pending(self, origin, key):
        with patch.object(evidence, "publish_file", side_effect=OSError("injected before copy")):
            result = self.post(origin, key)
        self.assertEqual(result.status_code, 202)
        return result.json()

    def operator(self, mode, origin, key):
        result = subprocess.run([sys.executable, "-B", "-m", MODULE, mode, str(origin[0]), str(origin[1]), key],
                                timeout=15, capture_output=True, check=False)
        print(json.dumps({"child_mode": mode, "actual_exit": result.returncode,
                          "expected_exit": {"crash": 73, "exhausted-copy": 76}.get(mode, 0)}), flush=True)
        self.assertEqual(result.returncode, {"crash": 73, "exhausted-copy": 76}.get(mode, 0))

    def test_01_supported_formats_and_cross_case_identity(self):
        csv_origin = self.origin()
        other = self.origin()
        capture = "2026-11-08T12:34:56.123456+05:30"
        # Supply one-byte HTTP content chunks; TestClient may coalesce ASGI frames.
        with ThreadPoolExecutor(max_workers=2) as executor:
            first_post = executor.submit(self.post, csv_origin, "csv", iter(bytes([value]) for value in CSV), capture=capture)
            second_post = executor.submit(self.post, other, "csv")
            response, other_response = first_post.result(10), second_post.result(10)
        self.assertEqual(response.status_code, 201)
        self.assertEqual(other_response.status_code, 201)
        first = response.json()
        self.assertEqual(first["original"]["captured_at_original"], capture)
        self.assertEqual(first["original"]["captured_at_offset"], "+05:30")
        self.assertEqual(self.range(csv_origin, first["original"]).content, CSV)
        self.assertEqual(self.range(csv_origin, first["extracted"]).json(), {"columns": ["name", "value"], "rows": [["café", "001"]]})
        self.assertEqual(self.post(csv_origin, "csv", capture=capture).json(), first)
        second = other_response.json()
        self.assertEqual(first["original"]["artifact_id"], second["original"]["artifact_id"])
        self.assertNotEqual(first["original"]["source_id"], second["original"]["source_id"])
        self.assertFalse(second["original_content_reused"])
        self.assertEqual(self.range(other, first["original"]).status_code, 404)
        for data, name, mime, expected in ((b"\xef\xbb\xbfabc", "a.txt", "text/plain", b"abc"),
                (b'{"value":123456789012345678901234567890}', "a.json", "application/json", None)):
            origin = self.origin()
            reply = self.post(origin, "format", data, name=name, mime=mime)
            self.assertEqual(reply.status_code, 201)
            body = reply.json()
            self.assertEqual(self.range(origin, body["original"]).content, data)
            if expected is None:
                self.assertIsNone(body["extracted"])
            else:
                self.assertEqual(self.range(origin, body["extracted"]).content, expected)

    def test_02_invalid_and_stale_requests_spend_no_slot(self):
        origin = self.origin()
        before = sorted((self.root / imports.BUDGET).iterdir())
        for index in range(20):
            self.assert_code(self.post(origin, f"stale-{index}", revision=2), 409, "stale_revision")
        for data, name, mime, status, code in ((b"{", "a.json", "application/json", 422, "invalid_json"),
                (b'a,b\n"open', "a.csv", "text/csv", 422, "invalid_csv"),
                (b"\xf0\x9f", "a.txt", "text/plain", 422, "truncated_utf8"),
                (b"a" * (imports.MAX_INPUT + 1), "a.txt", "text/plain", 413, "byte_limit")):
            self.assert_code(self.post(origin, str(uuid4()), data, name=name, mime=mime), status, code)
        self.assertEqual(sorted((self.root / imports.BUDGET).iterdir()), before)

    def test_03_actual_exit_after_first_rename_and_new_process_recovery(self):
        origin, key = self.origin(), "restart"
        # Use unique hashes so exactly one real rename occurs before the fault.
        original = CSV + b"unique,restart\r\n"
        with patch.object(evidence, "publish_file", side_effect=OSError("injected before copy")):
            response = self.post(origin, key, original)
        self.assertEqual(response.status_code, 202)
        pending = response.json()
        self.operator("crash", origin, key)
        self.assertEqual(sum((self.root / "blobs" / pending[name]["sha256"]).exists() for name in ("original", "extracted")), 1)
        for name in ("original", "extracted"):
            self.assert_code(self.range(origin, pending[name]), 503, "publication_pending")
        self.assertEqual(evidence.reconcile(self.engine, self.root)["repaired"], [])
        recovered = subprocess.run([sys.executable, "-B", "-m", "infra.core.reconcile",
            "--import-principal", str(origin[0]), "--import-case", str(origin[1]),
            "--import-key-stdin", "--import-fixture-manifest", str(self.manifest)],
            input=(key + "\n").encode("ascii"), timeout=15, capture_output=True, check=False)
        print(json.dumps({"child_mode": "reconcile-cli", "actual_exit": recovered.returncode, "expected_exit": 0}), flush=True)
        self.assertEqual(recovered.returncode, 0)
        self.assertEqual(json.loads(recovered.stdout), {"status": "committed",
            "original_id": pending["original"]["id"], "extracted_id": pending["extracted"]["id"]})
        replay = self.post(origin, key, original)
        self.assertEqual(replay.status_code, 201)
        self.assertEqual(replay.json()["admitted_case_revision"], 2)
        self.assertEqual(self.range(origin, replay.json()["original"]).content, original)

    def test_04_wrong_stage_binding_fails_before_blob_access(self):
        origin = self.origin()
        pending = self.pending(origin, "swapped")
        with self.engine.begin() as conn:
            names = {str(row.id): row.stage_name for row in conn.execute(text(
                "SELECT id,stage_name FROM artifact_associations WHERE case_id=:case"), {"case": origin[1]})}
            conn.execute(text("UPDATE artifact_associations SET stage_name=:stage WHERE id=:id"),
                         {"stage": names[pending["extracted"]["id"]], "id": UUID(pending["original"]["id"])})
        with patch.object(evidence, "publish_file", side_effect=AssertionError("Blob touched before binding")) as publish:
            self.assert_code(self.post(origin, "swapped"), 503, "import_integrity_unavailable")
            publish.assert_not_called()
        # Reuse this pending receipt; mutate authority only after prepare read it.
        before = inventory(self.root)
        slots = tuple((self.root / imports.BUDGET).iterdir())
        complete = imports.complete_import
        app_engine = self.app.state.engine
        for action in ("revoke", "rotate", "checkout", "check", "key"):
            failure = OperationalError("synthetic current recheck failure", {}, OSError())

            def deny_or_fail(*args, **kwargs):
                with self.engine.begin() as conn:
                    if action == "revoke":
                        conn.execute(text("UPDATE case_grants SET can_write=false WHERE principal_id=:id"), {"id": origin[0]})
                    elif action == "rotate":
                        conn.execute(text("UPDATE principals SET token_hash=:hash WHERE id=:id"),
                                     {"id": origin[0], "hash": hashlib.sha256(b"rotated pending fixture").hexdigest()})
                with ExitStack() as faults:
                    if action == "checkout":
                        faults.enter_context(patch.object(app_engine, "begin", side_effect=failure))
                    elif action == "check":
                        faults.enter_context(patch.object(imports, "authorize", side_effect=failure))
                    elif action == "key":
                        faults.enter_context(patch.object(imports, "journal_row", side_effect=failure))
                    return complete(*args, **kwargs)

            try:
                with patch.object(imports, "complete_import", side_effect=deny_or_fail), \
                        patch.object(evidence, "publish_file", side_effect=AssertionError("Denied replay touched blobs")):
                    result = self.post(origin, "swapped")
                expected = {"revoke": (403, "grant_required"), "rotate": (401, "authentication_required")}
                self.assert_code(result, *expected.get(action, (503, "import_recheck_unavailable")))
                for field in ("original", "extracted", "admitted_case_revision", "derivation"):
                    self.assertNotIn(field, result.json())
            finally:
                with self.engine.begin() as conn:
                    conn.execute(text("UPDATE case_grants SET can_write=true WHERE principal_id=:id"), {"id": origin[0]})
                    conn.execute(text("UPDATE principals SET token_hash=:hash WHERE id=:id"),
                                 {"id": origin[0], "hash": hashlib.sha256(origin[2].encode()).hexdigest()})
            with self.engine.connect() as conn:
                journal = imports.journal_row(conn, imports.operation_key(origin[0], origin[1], "swapped"), locked=False)
                self.assertEqual(journal["status"], 202)
                self.assertEqual(conn.execute(text("SELECT revision FROM cases WHERE id=:id"), {"id": origin[1]}).scalar_one(), 2)
            self.assertEqual(inventory(self.root), before)
            self.assertEqual(tuple((self.root / imports.BUDGET).iterdir()), slots)

    def test_05_mixed_legacy_b_then_a_and_group_a_then_b(self):
        origin, key = self.origin(), "mixed"
        raw = CSV + b"unique,mixed\r\n"
        with patch.object(evidence, "publish_file", side_effect=OSError("injected before copy")):
            response = self.post(origin, key, raw)
        self.assertEqual(response.status_code, 202)
        group = response.json()
        a, b = sorted(group[role]["sha256"] for role in ("original", "extracted"))
        parsed = import_core.import_chunks((raw,), logical_name="source.csv", media_type="text/csv", association_id=uuid4(),
                                           limits=import_core.ImportLimits(imports.MAX_INPUT, imports.MAX_OUTPUT))
        payloads = {parsed.artifact.sha256: parsed.original, parsed.extracted_artifact.sha256: parsed.extracted}
        legacy = self.origin()
        legacy_ids = {}
        with self.engine.begin() as conn:
            for digest, imported_at in ((b, "2026-01-01"), (a, "2026-01-02")):
                association = uuid4()
                legacy_ids[digest] = association
                name = str(uuid4()) + ".stage"
                (self.root / "staging" / name).write_bytes(payloads[digest])
                conn.execute(text("""INSERT INTO artifact_associations(id,case_id,artifact_id,source_id,original_name,media_type,
                    imported_at,publication_status,stage_name) SELECT :id,:case,id,:source,'legacy.txt','text/plain',
                    CAST(:time AS timestamptz),'pending',:stage FROM artifacts WHERE sha256=:sha"""),
                    {"id": association, "case": legacy[1], "source": uuid4(), "time": imported_at, "stage": name, "sha": digest})
        b_held, allow_b, group_ready, allow_group, group_wait, legacy_wait = (Event() for _ in range(6))
        pid = {}
        evidence_lock, group_lock = evidence.lock, imports.lock

        def legacy_lock(conn, name):
            if name == "blob:" + a:
                pid["legacy_a"] = conn.execute(text("SELECT pg_backend_pid()")).scalar_one()
                legacy_wait.set()
            evidence_lock(conn, name)
            if name == "blob:" + b:
                pid["legacy_b"] = conn.execute(text("SELECT pg_backend_pid()")).scalar_one()
                b_held.set()
                if not allow_b.wait(TIME):
                    raise AssertionError("Legacy barrier expired")

        def import_lock(conn, name):
            if name == "blob:" + b:
                pid["group"] = conn.execute(text("SELECT pg_backend_pid()")).scalar_one()
                group_wait.set()
            group_lock(conn, name)
            if name == "blob:" + b:
                group_ready.set()
                if not allow_group.wait(TIME):
                    raise AssertionError("Group barrier expired")

        with patch.object(evidence, "lock", side_effect=legacy_lock), patch.object(imports, "lock", side_effect=import_lock):
            with ThreadPoolExecutor(max_workers=2) as executor:
                recovery = executor.submit(evidence.reconcile, self.engine, self.root, 2)
                try:
                    self.assertTrue(b_held.wait(TIME))
                    group_future = executor.submit(imports.complete_import, self.engine, self.activation, origin[0], origin[1], key)
                    self.assertTrue(group_wait.wait(TIME))
                    self.assertTrue(wait_advisory(self.engine, pid["group"], pid["legacy_b"], "blob:" + b))
                    self.assertTrue(has_advisory(self.engine, pid["group"], "blob:" + a))
                    allow_b.set()
                    self.assertTrue(group_ready.wait(TIME))
                    self.assertTrue(legacy_wait.wait(TIME))
                    self.assertTrue(wait_advisory(self.engine, pid["legacy_a"], pid["group"], "blob:" + a))
                    with self.engine.connect() as conn:
                        self.assertEqual(evidence.association(conn, legacy_ids[b])["publication_status"], "committed")
                    allow_group.set()
                    self.assertEqual(group_future.result(TIME).status, "committed")
                    self.assertEqual(recovery.result(TIME)["repaired"], [str(legacy_ids[b]), str(legacy_ids[a])])
                    with self.engine.connect() as conn:
                        self.assertEqual(conn.execute(text("SELECT revision FROM cases WHERE id=:id"), {"id": origin[1]}).scalar_one(), 2)
                    for role in ("original", "extracted"):
                        self.assertEqual(self.range(origin, group[role]).status_code, 200)
                finally:
                    allow_b.set()
                    allow_group.set()

    def test_06_authority_changes_after_complete_intake(self):
        for action in ("revoke", "rotate"):
            origin = self.origin()
            prepared = self.app.state.imports.prepare
            reached, release = Event(), Event()
            before = sorted((self.root / imports.BUDGET).iterdir())

            def delayed(*args):
                reached.set()
                if not release.wait(TIME):
                    raise AssertionError("Authority barrier expired")
                return prepared(*args)

            with patch.object(self.app.state.imports, "prepare", side_effect=delayed):
                with ThreadPoolExecutor(max_workers=1) as executor:
                    future = executor.submit(self.post, origin, action)
                    try:
                        self.assertTrue(reached.wait(TIME))
                        with self.engine.begin() as conn:
                            if action == "revoke":
                                conn.execute(text("UPDATE case_grants SET can_write=false WHERE principal_id=:id"), {"id": origin[0]})
                            else:
                                conn.execute(text("UPDATE principals SET token_hash=:hash WHERE id=:id"),
                                             {"id": origin[0], "hash": hashlib.sha256(b"rotated public fixture").hexdigest()})
                    finally:
                        release.set()
                    response = future.result(TIME)
            self.assert_code(response, 403 if action == "revoke" else 401,
                             "grant_required" if action == "revoke" else "authentication_required")
            self.assertEqual(sorted((self.root / imports.BUDGET).iterdir()), before)

    def test_07_admission_acknowledgement_loss_before_and_after_real_commit(self):
        for after_commit in (False, True):
            origin, key = self.origin(), str(uuid4())
            engine = self.app.state.engine
            real_begin = engine.begin
            failure = OperationalError("synthetic acknowledgement loss", {}, OSError())

            @contextmanager
            def uncertain_begin():
                with real_begin() as conn:
                    yield conn
                    if not after_commit:
                        raise failure
                raise failure

            original_admit = imports.admit

            def uncertain_admission(*args):
                with patch.object(engine, "begin", side_effect=uncertain_begin):
                    return original_admit(*args)

            with patch.object(imports, "admit", side_effect=uncertain_admission):
                self.assert_code(self.post(origin, key), 503, "import_admission_unconfirmed")
            with self.engine.connect() as conn:
                row = imports.journal_row(conn, imports.operation_key(origin[0], origin[1], key), locked=False)
                self.assertEqual(row is not None, after_commit)
            replay = self.post(origin, key)
            self.assertEqual(replay.status_code, 201)
            self.assertEqual(replay.json()["admitted_case_revision"], 2)

    def test_08_same_key_and_same_revision_contenders(self):
        for same_key in (True, False):
            origin = self.origin()
            keys = ("first", "first" if same_key else "second")
            holding, waiting, release = Event(), Event(), Event()
            pids = []
            actual_row, actual_slot = imports.journal_row, imports.reserve_slot

            def observe(conn, identity, *, locked):
                if locked and not release.is_set() and len(pids) < 2:
                    pids.append(conn.execute(text("SELECT pg_backend_pid()")).scalar_one())
                    if len(pids) == 2:
                        waiting.set()
                return actual_row(conn, identity, locked=locked)

            def hold(activation):
                holding.set()
                if not release.wait(TIME):
                    raise AssertionError("Admission barrier expired")
                return actual_slot(activation)

            with patch.object(imports, "journal_row", side_effect=observe), patch.object(imports, "reserve_slot", side_effect=hold):
                with ThreadPoolExecutor(max_workers=2) as executor:
                    first = executor.submit(self.post, origin, keys[0])
                    try:
                        self.assertTrue(holding.wait(TIME))
                        second = executor.submit(self.post, origin, keys[1])
                        self.assertTrue(waiting.wait(TIME))
                        if same_key:
                            namespace = f"idem:{origin[0]}:import:v1:{origin[1]}:first"
                            self.assertTrue(wait_advisory(self.engine, pids[1], pids[0], namespace))
                        else:
                            self.assertTrue(wait_transaction(self.engine, pids[1], pids[0]))
                    finally:
                        release.set()
                    replies = [first.result(TIME), second.result(TIME)]
            self.assertEqual(sorted(reply.status_code for reply in replies), [201, 201] if same_key else [201, 409])
            winner = next(reply.json() for reply in replies if reply.status_code == 201)
            if same_key:
                self.assertEqual(replies[1].json(), winner)
                self.assert_code(self.post(origin, "first", CSV + b"x,y\r\n"), 409, "idempotency_conflict")
            with self.engine.connect() as conn:
                self.assertEqual(conn.execute(text("SELECT revision FROM cases WHERE id=:id"), {"id": origin[1]}).scalar_one(), 2)
                self.assertEqual(conn.execute(text("SELECT count(*) FROM artifact_associations WHERE case_id=:id"),
                                              {"id": origin[1]}).scalar_one(), 2)

    def test_09_corrupt_existing_target_preserved_and_both_members_pending(self):
        origin, key = self.origin(), "corrupt"
        data = CSV + b"unique,corrupt\r\n"
        with patch.object(evidence, "publish_file", side_effect=OSError("injected before copy")):
            pending = self.post(origin, key, data)
        self.assertEqual(pending.status_code, 202)
        body = pending.json()
        corrupt = self.root / "blobs" / body["original"]["sha256"]
        with corrupt.open("xb") as handle:
            handle.write(b"synthetic corruption")
        self.assert_code(self.post(origin, key, data), 503, "import_integrity_unavailable")
        self.assertEqual(corrupt.read_bytes(), b"synthetic corruption")
        for role in ("original", "extracted"):
            self.assert_code(self.range(origin, body[role]), 503, "publication_pending")

    def test_10_disconnect_before_and_after_admission_handoff(self):
        for point in ("mid_body", "before_submit", "after_commit"):
            origin = self.origin()
            reached, disconnect, release = Event(), Event(), Event()
            messages = []
            receive_disconnect = imports.receive_disconnect

            async def observed_disconnect(request):
                observed = await receive_disconnect(request)
                # No await between this observation and route-side flag assignment.
                disconnect.set()
                return observed

            before = len(tuple((self.root / imports.BUDGET).iterdir()))
            function = "prepare" if point == "before_submit" else "settle"
            original = getattr(self.app.state.imports, function)

            def hold(*args):
                result = original(*args)
                reached.set()
                if not release.wait(TIME):
                    raise AssertionError("Disconnect barrier expired")
                return result

            async def invoke():
                frames = 0
                receiving = False

                async def receive():
                    nonlocal frames, receiving
                    if receiving:
                        raise AssertionError("Concurrent ASGI receive")
                    receiving = True
                    try:
                        frames += 1
                        if frames == 1:
                            return {"type": "http.request", "body": CSV, "more_body": point == "mid_body"}
                        if point != "mid_body" and not await asyncio.to_thread(reached.wait, TIME):
                            raise AssertionError("Worker did not reach disconnect barrier")
                        if point == "mid_body":
                            disconnect.set()
                        return {"type": "http.disconnect"}
                    finally:
                        receiving = False

                async def send(message):
                    messages.append(dict(message))

                scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
                         "scheme": "http", "path": f"/api/v1/cases/{origin[1]}/imports", "root_path": "",
                         "query_string": b"logical_name=source.csv&expected_revision=1",
                         "headers": [(b"authorization", ("Bearer " + origin[2]).encode()),
                                     (b"idempotency-key", b"disconnect"), (b"content-type", b"text/csv")]}
                await asyncio.wait_for(self.app(scope, receive, send), 10)
                tasks = tuple(self.app.state.imports.tasks)
                if tasks:
                    await asyncio.wait_for(asyncio.shield(asyncio.gather(*tasks)), 10)
                await asyncio.sleep(0)
                self.assertEqual(self.app.state.imports.slots, 0)

            with patch.object(self.app.state.imports, function, side_effect=hold), \
                    patch.object(imports, "receive_disconnect", new=observed_disconnect):
                with ThreadPoolExecutor(max_workers=1) as executor:
                    future = executor.submit(self.client.portal.call, invoke)
                    try:
                        self.assertTrue(disconnect.wait(TIME))
                    finally:
                        release.set()
                    future.result(10)
            starts = [message["status"] for message in messages if message["type"] == "http.response.start"]
            if starts:
                self.assertEqual(starts, [201 if point == "after_commit" else 422])
                body = b"".join(message.get("body", b"") for message in messages if message["type"] == "http.response.body")
                if body:
                    response = json.loads(body)
                    self.assertEqual(response["status"] if point == "after_commit" else response["code"],
                                     "committed" if point == "after_commit" else "invalid_import_body")
            with self.engine.connect() as conn:
                journal = imports.journal_row(conn, imports.operation_key(origin[0], origin[1], "disconnect"), locked=False)
            if point == "after_commit":
                self.assertEqual(journal["status"], 201)
                self.assertEqual(self.post(origin, "disconnect").status_code, 201)
            else:
                self.assertIsNone(journal)
            self.assertEqual(len(tuple((self.root / imports.BUDGET).iterdir())), before + int(point == "after_commit"))

    def test_11_legacy_fixed_scan_and_partial_disposition(self):
        case = self.origin()[1]
        ids = [uuid4() for _ in range(6)]
        with self.engine.begin() as conn:
            for index, item_id in enumerate(ids):
                content = f"legacy recovery fixture {index}".encode()
                stage, artifact = str(uuid4()) + ".stage", uuid4()
                if index != 2:
                    (self.root / "staging" / stage).write_bytes(content)
                conn.execute(text("INSERT INTO artifacts(id,sha256,bytes) VALUES(:id,:sha,:bytes)"),
                             {"id": artifact, "sha": hashlib.sha256(content).hexdigest(), "bytes": len(content)})
                conn.execute(text("""INSERT INTO artifact_associations(id,case_id,artifact_id,source_id,original_name,
                    media_type,publication_status,stage_name,imported_at) VALUES(:id,:case,:artifact,:source,
                    'legacy.txt','text/plain','pending',:stage,CAST(:time AS timestamptz))"""),
                    {"id": item_id, "case": case, "artifact": artifact, "source": uuid4(), "stage": stage,
                     "time": f"2026-02-0{index + 1}T00:00:00Z"})
        actual_begin, count = self.engine.begin, 0

        @contextmanager
        def controlled_begin():
            nonlocal count
            count += 1
            if count == 2:
                # Change the second fixed candidate after the scan and before
                # its reselect, using an independent committed transaction.
                with actual_begin() as conn:
                    conn.execute(text("SELECT id FROM artifact_associations WHERE id=:id FOR UPDATE"), {"id": ids[1]})
                    evidence.publish(conn, self.root, ids[1])
            with actual_begin() as conn:
                yield conn
            if count == 5:
                raise OperationalError("synthetic legacy acknowledgement loss", {}, OSError())

        with actual_begin() as holder:
            holder.execute(text("SELECT id FROM artifact_associations WHERE id=:id FOR UPDATE"), {"id": ids[0]})
            with patch.object(self.engine, "begin", side_effect=controlled_begin):
                result = evidence.reconcile(self.engine, self.root, limit=6)
        self.assertEqual(result["skipped"], [
            {"id": str(ids[0]), "reason": "locked_or_changed"},
            {"id": str(ids[1]), "reason": "settled_missing_or_ineligible"}])
        self.assertEqual(result["pending"], [str(ids[2])])
        self.assertEqual(result["repaired"], [str(ids[3])])
        self.assertEqual(result["unconfirmed"], [str(ids[4])])
        self.assertEqual(result["unattempted"], [str(ids[5])])
        with self.engine.connect() as conn:
            self.assertEqual(evidence.association(conn, ids[4])["publication_status"], "committed")
            self.assertEqual(evidence.association(conn, ids[5])["publication_status"], "pending")


    def test_12_second_copy_failure_recovers_exact_group(self):
        origin, key = self.origin(), "second-copy"
        data = CSV + b"unique,second-copy\r\n"
        publish = evidence.publish_file
        calls = 0

        def fail_second(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("injected before second copy")
            return publish(*args, **kwargs)

        with patch.object(evidence, "publish_file", side_effect=fail_second):
            response = self.post(origin, key, data)
        self.assertEqual(response.status_code, 202)
        pending = response.json()
        self.assertEqual(calls, 2)
        self.assertEqual(sum((self.root / "blobs" / pending[role]["sha256"]).exists()
                             for role in ("original", "extracted")), 1)
        for role in ("original", "extracted"):
            self.assert_code(self.range(origin, pending[role]), 503, "publication_pending")
        replay = self.post(origin, key, data)
        self.assertEqual(replay.status_code, 201)
        self.assertEqual(replay.json()["admitted_case_revision"], 2)
        for role in ("original", "extracted"):
            member = replay.json()[role]
            content = self.range(origin, member).content
            self.assertEqual(hashlib.sha256(content).hexdigest(), member["sha256"])
            self.assertEqual(len(content), member["bytes"])

    def test_13_group_commit_acknowledgement_loss_replays_without_admission(self):
        origin, key = self.origin(), "group-acknowledgement"
        data = CSV + b"unique,group-acknowledgement\r\n"
        engine = self.app.state.engine
        real_begin, complete = engine.begin, imports.complete_import

        @contextmanager
        def lost_acknowledgement():
            with real_begin() as conn:
                yield conn
            raise OperationalError("synthetic publication acknowledgement loss", {}, OSError())

        def uncertain_publication(*args, **kwargs):
            with patch.object(engine, "begin", side_effect=lost_acknowledgement):
                return complete(*args, **kwargs)

        with patch.object(imports, "complete_import", side_effect=uncertain_publication):
            response = self.post(origin, key, data)
        self.assertEqual(response.status_code, 202)
        before = inventory(self.root)
        slots = tuple((self.root / imports.BUDGET).iterdir())
        with self.engine.connect() as conn:
            row = imports.journal_row(conn, imports.operation_key(origin[0], origin[1], key), locked=False)
            self.assertEqual(row["status"], 201)
        replay = self.post(origin, key, data)
        self.assertEqual(replay.status_code, 201)
        self.assertEqual(replay.json()["admitted_case_revision"], 2)
        self.assertEqual(inventory(self.root), before)
        self.assertEqual(tuple((self.root / imports.BUDGET).iterdir()), slots)
        self.assertEqual(len(slots), 16)
        self.assertLessEqual(sum(len(tuple(slot.iterdir())) for slot in slots), 26)
        self.assertLessEqual(sum(size for name, (size, _) in before.items()
                                 if name.startswith("staging/import-v1-")), 240 * imports.MAX_INPUT)


class BudgetProof(DurableProof):
    # This class is loaded explicitly with only its own case below.
    def test_budget(self):
        origin = self.origin()
        data = CSV + b"unique,budget\r\n"

        def fail_after_reservation(*args, **kwargs):
            path = kwargs["temporary_path"]()
            with path.open("xb") as target:
                target.write(b"retained partial")
            raise OSError("injected copy failure")

        with patch.object(evidence, "publish_file", side_effect=fail_after_reservation):
            for _ in range(4):
                self.assertEqual(self.post(origin, "budget", data).status_code, 202)
        retained = inventory(self.root)
        self.operator("exhausted-copy", origin, "budget")
        self.assert_code(self.post(origin, "budget", data), 503, "import_publication_budget_exhausted")
        self.assertEqual(inventory(self.root), retained)
        self.assertEqual(len(tuple((self.root / imports.BUDGET / "00").iterdir())), 4)
        for slot in imports.SLOTS[1:-1]:
            self.assertEqual(imports.reserve_slot(self.activation), slot)
        (self.root / "proof-control").mkdir(mode=0o700)
        origins = (self.origin(), self.origin())
        commands = [[sys.executable, "-B", "-m", MODULE, "last-slot", label, str(origin[0]), str(origin[1])]
                    for label, origin in zip(("a", "b"), origins)]
        with ThreadPoolExecutor(max_workers=2) as executor:
            attempts = [executor.submit(subprocess.run, command, timeout=15, capture_output=True, check=False) for command in commands]
            exits = []
            for label, item in zip(("last-slot-a", "last-slot-b"), attempts):
                actual = item.result(TIME + 15).returncode
                exits.append(actual)
                print(json.dumps({"child_mode": label, "actual_exit": actual, "expected_exit": [0, 75]}), flush=True)
        self.assertEqual(sorted(exits), [0, 75])
        winner = origins[exits.index(0)]
        loser = origins[exits.index(75)]
        with self.engine.connect() as conn:
            self.assertIsNone(imports.journal_row(conn, imports.operation_key(loser[0], loser[1], "last-slot"), locked=False))
            self.assertEqual(conn.execute(text("SELECT revision FROM cases WHERE id=:id"), {"id": loser[1]}).scalar_one(), 1)
            self.assertEqual(conn.execute(text("SELECT count(*) FROM artifact_associations WHERE case_id=:id"),
                                          {"id": loser[1]}).scalar_one(), 0)
            receipt = imports.journal_row(conn, imports.operation_key(winner[0], winner[1], "last-slot"), locked=False)
            self.assertEqual(receipt["status"], 201)
            self.assertEqual(conn.execute(text("SELECT revision FROM cases WHERE id=:id"), {"id": winner[1]}).scalar_one(), 2)
            self.assertEqual(conn.execute(text("SELECT count(*) FROM artifact_associations WHERE case_id=:id"),
                                          {"id": winner[1]}).scalar_one(), 2)
        markers = tuple((self.root / imports.BUDGET / "15").iterdir())
        self.assertEqual({marker.name for marker in markers}, {"original-copy-1", "extracted-copy-1"})
        self.assertTrue(all(marker.is_file() and not marker.is_symlink() and marker.stat().st_size == 0 for marker in markers))
        self.assertEqual(sum(len(tuple(slot.iterdir())) for slot in (self.root / imports.BUDGET).iterdir()), 6)
        settled = self.post(winner, "last-slot")
        self.assertEqual(settled.status_code, 201)
        for role in ("original", "extracted"):
            member = settled.json()[role]
            visible = self.range(winner, member)
            self.assertEqual(visible.status_code, 200)
            self.assertEqual(len(visible.content), member["bytes"])
            self.assertEqual(hashlib.sha256(visible.content).hexdigest(), member["sha256"])
        self.assert_code(self.post(self.origin(), "exhausted"), 503, "import_fixture_budget_exhausted")
        self.assertEqual(len(tuple((self.root / imports.BUDGET).iterdir())), 16)
        self.assertLessEqual(sum(size for name, (size, _) in inventory(self.root).items() if name.startswith("staging/import-v1-")), 240 * imports.MAX_INPUT)


def proof():
    _, _, _ = fixture()
    if os.environ["OMNIFORGE_IMPORT_PROOF"] == "budget":
        suite = unittest.TestSuite([BudgetProof("test_budget")])
    else:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(DurableProof)
    result = unittest.TextTestRunner(failfast=True, verbosity=2).run(suite)
    return int(not result.wasSuccessful())


if __name__ == "__main__":
    try:
        exit_code = child(sys.argv[1], sys.argv[2:]) if len(sys.argv) > 1 else proof()
    except (Exception, KeyboardInterrupt):
        exit_code = 1
    raise SystemExit(exit_code)

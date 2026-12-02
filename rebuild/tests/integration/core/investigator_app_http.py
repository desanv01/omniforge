"""PREPARED hosted-Linux app/real-PG proof; Main explicitly injects its engine.

No runner/config/env/token discovery, engine creation or import-time app/DB/file
operation. Only released test methods use PostgreSQL and in-process TestClient.
"""
from contextlib import contextmanager
import hashlib
import importlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import text

from adapters.models.contracts import Budget
from adapters.models.mock import ScriptedMock
from adapters.secrets.enrollment import EnrollmentBinding
from adapters.secrets.store import CredentialRef, SecretStoreError, SecretValue
from services.api.db import MIGRATION, migration_at
from services.api.profiles import repository
from services.api.providers.answer import SEARCH_PAGE_BYTES
from services.api.providers.case_answer_resolver import InvestigatorProfilePin, InvestigatorResolver
from services.api.settings import Settings
from tests.integration.core.worker_authority import snapshot, schema_projection

PRIVATE = "SYNTHETIC_PRIVATE_INVESTIGATOR_APP_TEXT"


def search_round():
    return {"usage": {"prompt_tokens": 10, "completion_tokens": 5}, "choices": [{
        "finish_reason": "tool_calls", "message": {"role": "assistant", "content": None,
        "tool_calls": [{"id": "search-1", "type": "function", "function": {
            "name": "search_case", "arguments": '{"query":"α","limit":1}'}}]}}]}


def final_round():
    import json
    return {"usage": {"prompt_tokens": 20, "completion_tokens": 10}, "choices": [{
        "finish_reason": "stop", "message": {"role": "assistant", "content": json.dumps({
            "observations": [], "claims": [], "outcome": "insufficient_data", "reason": "Selected candidates only."})}}]}


class FakeSecretPort:
    def __init__(self, owner):
        self.owner, self.values = owner, []

    def get(self, reference):
        self.owner.assertEqual(self.owner.engine.pool.checkedout(), 0)
        self.owner.assertEqual(reference, self.owner.reference)
        value = SecretValue(b"unused-synthetic-app-proof")
        self.values.append(value)
        return value


class ScriptedProvider(ScriptedMock):
    def __init__(self, owner, rounds, callback=None):
        super().__init__(rounds)
        self.owner, self.callback, self.tool_messages = owner, callback, []

    def complete(self, profile, secret, payload, timeout):
        self.owner.assertEqual(self.owner.engine.pool.checkedout(), 0)
        self.owner.assertEqual((profile.id, profile.revision, profile.credential_ref),
                               (self.owner.profile_id, 3, self.owner.reference))
        self.tool_messages.extend(item["content"] for item in payload["messages"] if item["role"] == "tool")
        result = super().complete(profile, secret, payload, timeout)
        if self.callback is not None:
            self.callback()
        return result


class InvestigatorAppHttpCoreProof(unittest.TestCase):
    engine = None
    artifact_root = None

    def setUp(self):
        if self.engine is None:
            raise RuntimeError("Main must inject a dedicated migrated investigator proof engine")
        self.baseline = self.ready = None
        temporary = tempfile.TemporaryDirectory(prefix="omniforge-investigator-app-proof-", dir=self.artifact_root)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.root.chmod(0o700)
        (self.root / "blobs").mkdir(mode=0o700)
        (self.root / "staging").mkdir(mode=0o700)
        self.files = {}
        self.addCleanup(self.preserve_scope)
        self.owner, self.reader, self.outsider = (uuid4() for _ in range(3))
        self.case, self.foreign_case, self.profile_id = (uuid4() for _ in range(3))
        # Fresh synthetic preimages only; no environment/local authentication read.
        self.tokens = {principal: "synthetic-investigator-app:" + str(principal)
                       for principal in (self.owner, self.reader, self.outsider)}
        self.reference = CredentialRef("wincred:omniforge:v1:" + str(uuid4()))
        self.budget = Budget(calls=2, input_tokens=100000, output_tokens=1024,
                             wall_seconds=30, tool_bytes=SEARCH_PAGE_BYTES)
        with self.engine.begin() as conn:
            self.assertEqual(conn.get_isolation_level(), "READ COMMITTED")
            self.assertEqual(migration_at(conn), MIGRATION)
            self.baseline, self.schema = snapshot(conn), schema_projection(conn)
            for principal in self.tokens:
                conn.execute(text("INSERT INTO principals(id,label,token_hash) VALUES(:p,'synthetic investigator app',:h)"),
                    {"p": principal, "h": hashlib.sha256(self.tokens[principal].encode()).hexdigest()})
            for case in (self.case, self.foreign_case):
                conn.execute(text("INSERT INTO cases(id,revision,title,objective,policy_profile_ref) "
                    "VALUES(:c,1,'synthetic investigator app','Selected evidence only','local-read-only-v1')"), {"c": case})
            for principal, case, write in ((self.owner, self.case, True), (self.reader, self.case, False),
                                            (self.outsider, self.foreign_case, True)):
                conn.execute(text("INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:p,:c,:w)"),
                             {"p": principal, "c": case, "w": write})
            values = {"label": "synthetic investigator app", "endpoint": "https://api.deepseek.com/chat/completions",
                      "model": "synthetic-only", "caps": self.budget.model_dump(), "enabled": False}
            repository.append(conn, self.owner, self.case, values, self.profile_id, 1)
            operation = uuid4()
            binding = EnrollmentBinding(operation, self.owner, self.case, self.profile_id, 1, self.reference)
            conn.execute(text("INSERT INTO provider_enrollments(operation_id,principal_id,case_id,profile_id,"
                "credential_ref,expected_revision) VALUES(:o,:p,:c,:f,:r,1)"),
                {"o": operation, "p": self.owner, "c": self.case, "f": self.profile_id, "r": self.reference.value})
            repository.append(conn, self.owner, self.case, values, self.profile_id, 2, binding=binding)
            conn.execute(text("UPDATE provider_enrollments SET state='attached',attached_revision=2,"
                              "settled_at=clock_timestamp() WHERE operation_id=:o"), {"o": operation})
            repository.append(conn, self.owner, self.case, {**values, "enabled": True}, self.profile_id, 3)
            self.associations = {}
            for name, case, status in (("selected", self.case, "committed"), ("pending", self.case, "pending"),
                                        ("foreign", self.foreign_case, "committed")):
                association, artifact = uuid4(), uuid4()
                self.associations[name] = association
                raw = ("αxαx " + PRIVATE + str(association)).encode("utf-8")
                digest = hashlib.sha256(raw).hexdigest()
                self.files[digest] = raw
                descriptor = os.open(self.root / "blobs" / digest, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(descriptor, "wb") as output:
                    self.assertEqual(output.write(raw), len(raw))
                conn.execute(text("INSERT INTO artifacts(id,sha256,bytes) VALUES(:a,:h,:n)"),
                             {"a": artifact, "h": digest, "n": len(raw)})
                conn.execute(text("INSERT INTO artifact_associations(id,case_id,artifact_id,source_id,original_name,"
                    "media_type,publication_status,stage_name) VALUES(:a,:c,:b,:s,'synthetic-private-name',"
                    "'text/plain',:status,:stage)"), {"a": association, "c": case, "b": artifact,
                    "s": uuid4(), "status": status, "stage": str(uuid4()) + ".stage"})
        with self.engine.connect() as conn:
            self.ready = snapshot(conn)
        self.assertEqual(self.engine.pool.checkedout(), 0)

    def preserve_scope(self):
        try:
            if self.baseline is not None:
                with self.engine.connect() as conn:
                    current = snapshot(conn)
                    self.assertTrue(all(not (rows - current[name]) for name, rows in self.baseline.items()),
                                    "Original row multisets changed")
                    self.assertEqual(schema_projection(conn), self.schema, "Original schema changed")
                    self.assertEqual(migration_at(conn), MIGRATION)
                    if self.ready is not None:
                        self.assertEqual(current, self.ready, "Read-only HTTP proof changed fixture rows")
            self.assertEqual({path.name for path in (self.root / "blobs").iterdir()}, set(self.files))
            for digest, raw in self.files.items():
                self.assertEqual((self.root / "blobs" / digest).read_bytes(), raw)
            self.assertEqual(list((self.root / "staging").iterdir()), [])
            self.assertEqual({path.name for path in self.root.iterdir()}, {"blobs", "staging"})
        finally:
            self.assertEqual(self.engine.pool.checkedout(), 0)

    @contextmanager
    def client(self, rounds=(), *, mode="enabled", callback=None, core=False):
        store, transport = FakeSecretPort(self), ScriptedProvider(self, list(rounds), callback)
        if mode == "enabled":
            resolver = InvestigatorResolver(enabled=True, engine=self.engine, evidence_root=self.root,
                profile_pin=InvestigatorProfilePin(self.case, self.profile_id, 3, self.budget), store=store, transport=transport)
            # Owner-injected URL only, never discovered or emitted. App mount must
            # borrow the exact engine/root and its prescribed bounded pool shape.
            settings = Settings(database_url=self.engine.url.render_as_string(hide_password=False), artifact_root=self.root)
        else:
            resolver, settings = (None if mode == "absent" else InvestigatorResolver()), None
            if core:
                settings = Settings(database_url=self.engine.url.render_as_string(hide_password=False), artifact_root=self.root)
        owns_engine = core and mode != "enabled"
        with patch.object(Settings, "from_env", return_value=None):
            module = importlib.import_module("services.api.app")
            with patch.object(module, "engine_for", return_value=self.engine,
                    side_effect=None if owns_engine else AssertionError("No new app engine")) as construct, patch.object(
                    self.engine, "dispose", side_effect=None if owns_engine else AssertionError("App must not dispose borrowed proof engine")) as dispose, patch(
                    "adapters.models.deepseek.DeepSeekHTTPS.complete", side_effect=AssertionError("Real provider forbidden")) as live:
                app = module.create_app(settings=settings, investigator_resolver=resolver)
                self.assertIs(app.state.engine, self.engine if mode == "enabled" or core else None)
                with TestClient(app) as client:
                    yield client, store, transport
                if owns_engine:
                    construct.assert_called_once_with(settings)
                    dispose.assert_called_once_with()
                else:
                    construct.assert_not_called()
                    dispose.assert_not_called()
                live.assert_not_called()
        self.assertEqual(self.engine.pool.checkedout(), 0)
        for value in store.values:
            with self.assertRaises(SecretStoreError):
                value.reveal()

    def request(self, client, status, *, principal=None, case=None, selection=None, revision=1, search=False, private=True):
        response = client.post(f"/api/v1/cases/{case or self.case}/investigator/answer",
            json={"expected_case_revision": revision, "association_ids": [str(value) for value in (
                (self.associations["selected"],) if selection is None else selection)], "include_search": search},
            headers={"Authorization": "Bearer " + self.tokens[principal or self.owner]})
        self.assertEqual(response.status_code, status)
        self.assertEqual(response.headers["cache-control"], "private, no-store" if private else "no-store")
        for value in (PRIVATE, "synthetic-private-name", str(self.root), self.reference.value, *self.tokens.values()):
            self.assertNotIn(value, response.text)
        self.assertEqual(self.engine.pool.checkedout(), 0)
        if status != 200:
            self.assertEqual(response.json()["request_id"], response.headers["x-request-id"])
            self.assertEqual(response.json()["details"], {})
            self.assertNotIn("answer", response.json())
        return response

    def capabilities(self, client, store, transport, *, enabled, principal=None):
        before = (transport.calls, len(store.values))
        response = client.get("/api/v1/capabilities",
            headers={"Authorization": "Bearer " + self.tokens[principal or self.owner]})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["cache-control"], "no-store")
        body = response.json()
        self.assertEqual(body["schema_version"], 1)
        self.assertEqual(body["features"]["cases"]["status"], "available")
        self.assertEqual(body["features"]["artifacts"]["status"], "available")
        self.assertEqual(body["features"]["provider"]["status"], "unverified")
        if enabled:
            self.assertEqual(body["features"]["investigator_answer"], {
                "status": "available",
                "reason": "Explicit investigator answer endpoint supported; profile and case authorization are checked per request",
            })
        else:
            self.assertNotIn("investigator_answer", body["features"])
        self.assertEqual(set(body), {"schema_version", "features"})
        self.assertEqual(set(body["features"]), {"cases", "artifacts", "provider", "scheduler", "executor"}
                         | ({"investigator_answer"} if enabled else set()))
        for feature in body["features"].values():
            self.assertEqual(set(feature), {"status", "reason"})
        for value in (PRIVATE, "synthetic-private-name", str(self.root), self.reference.value,
                      str(self.case), str(self.profile_id), *self.tokens.values()):
            self.assertNotIn(value, response.text)
        self.assertEqual((transport.calls, len(store.values)), before)
        self.assertEqual(self.engine.pool.checkedout(), 0)

    def test_01_absent_default_and_explicit_disabled_mount_have_no_dispatch(self):
        for mode, status, private in (("absent", 404, False), ("disabled", 503, True)):
            with self.client(mode=mode) as (client, store, transport):
                self.request(client, status, private=private)
                self.assertEqual((transport.calls, len(store.values)), (0, 0))
            # Separately configure the ordinary authenticated core for capability
            # inspection; keep the original unconfigured mount assertions above.
            with self.client(mode=mode, core=True) as (client, store, transport):
                self.capabilities(client, store, transport, enabled=False)

    def test_02_explicit_mount_real_profile_grant_selection_and_verified_search(self):
        with self.client([search_round(), final_round()]) as (client, store, transport):
            self.capabilities(client, store, transport, enabled=True)
            response = self.request(client, 200, search=True)
            value = response.json()
            self.assertEqual((value["case_id"], value["case_revision"]), (str(self.case), 1))
            self.assertEqual(value["answer"]["outcome"], "insufficient_data")
            self.assertEqual(value["answer"]["observations"], [])
            self.assertEqual((transport.calls, len(store.values)), (2, 2))
            self.assertEqual(value["usage"]["tool_bytes"], SEARCH_PAGE_BYTES)
            self.assertEqual(value["usage"]["input_tokens"]["value"], 30)
            self.assertEqual(len(transport.tool_messages), 1)
            import json
            page = json.loads(transport.tool_messages[0])
            self.assertTrue(page["candidate_only"])
            self.assertEqual(page["coverage"], "supplied_snapshot_only")
            self.assertEqual((page["matches"][0]["association_id"], page["matches"][0]["start"],
                              page["matches"][0]["end"]), (str(self.associations["selected"]), 0, 2))
            self.assertEqual(page["total_matches"], 2)
            self.assertNotIn(PRIVATE, transport.tool_messages[0])

    def test_03_stale_foreign_pending_missing_and_read_grant_deny_before_provider(self):
        with self.client() as (client, store, transport):
            # Endpoint support is also visible to a read-granted principal; it
            # cannot confer the write/profile authority required by answer.
            self.capabilities(client, store, transport, enabled=True, principal=self.reader)
            self.assertEqual(self.request(client, 409, revision=2).json()["code"], "stale_revision")
            variants = ({"case": self.foreign_case}, {"case": uuid4()}, {"principal": self.outsider},
                {"principal": self.reader}, {"selection": (self.associations["foreign"],)},
                {"selection": (self.associations["pending"],)}, {"selection": (uuid4(),)})
            for variant in variants:
                self.assertEqual(self.request(client, 404, **variant).json()["code"], "not_found")
            self.assertEqual((transport.calls, len(store.values)), (0, 0))

    def test_04_committed_callback_revocation_blocks_publication_and_restores_only_owned_grant(self):
        changes = []
        def revoke():
            self.assertEqual(self.engine.pool.checkedout(), 0)
            with self.engine.begin() as conn:
                self.assertEqual(conn.execute(text("DELETE FROM case_grants WHERE principal_id=:p AND case_id=:c"),
                    {"p": self.owner, "c": self.case}).rowcount, 1)
            changes.append("committed after scripted response before release")
        try:
            with self.client([final_round()], callback=revoke) as (client, store, transport):
                self.assertEqual(self.request(client, 404).json()["code"], "not_found")
                self.assertEqual(changes, ["committed after scripted response before release"])
                self.assertEqual((transport.calls, len(store.values)), (1, 1))
                self.assertEqual(transport.tool_messages, [])
                with self.engine.connect() as conn:
                    self.assertEqual(conn.execute(text("SELECT count(*) FROM case_grants WHERE principal_id=:p AND case_id=:c"),
                        {"p": self.owner, "c": self.case}).scalar_one(), 0)
        finally:
            # Inspect only this newly seeded key even if a failure happened after
            # DELETE committed but before the callback recorded its receipt.
            with self.engine.begin() as conn:
                present = conn.execute(text("SELECT can_write FROM case_grants WHERE principal_id=:p AND case_id=:c"),
                    {"p": self.owner, "c": self.case}).scalar_one_or_none()
                if present is None:
                    conn.execute(text("INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:p,:c,true)"),
                                 {"p": self.owner, "c": self.case})
                else:
                    self.assertIs(present, True)

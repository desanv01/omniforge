"""Prepared real-PG composition fixture; Main must explicitly inject its engine.

No runner, configuration discovery, engine creation, model/store/network default or
import-time operation. Source/discovery is not an executed PostgreSQL proof.
"""
import hashlib
import json
import unittest
from uuid import uuid4

from sqlalchemy import event, text

from adapters.models.contracts import Budget, Profile, ReadOnlyContext
from adapters.models.mock import ScriptedMock
from adapters.secrets.store import CredentialRef, SecretStoreError, SecretValue
from services.api.db import MIGRATION, migration_at
from services.api.providers.answer import LIST_ITEM_BYTES, LIST_PAGE_OVERHEAD
from services.api.providers.case_investigator import case_answer
from services.api.streams import PrincipalContext
from tests.integration.core.worker_authority import snapshot, schema_projection


class SyntheticStore:
    def __init__(self, reference):
        self.reference, self.values = reference, []

    def get(self, reference):
        if reference != self.reference:
            raise AssertionError("Unexpected synthetic reference")
        value = SecretValue(b"unused-synthetic-composition-value")
        self.values.append(value)
        return value


class RecordingTransport(ScriptedMock):
    def __init__(self, responses):
        super().__init__(responses)
        self.tool_messages = []

    def complete(self, profile, secret, payload, timeout):
        self.tool_messages.extend(message["content"] for message in payload["messages"] if message["role"] == "tool")
        return super().complete(profile, secret, payload, timeout)


def listing_round():
    return {"usage": {"prompt_tokens": 10, "completion_tokens": 5}, "choices": [{
        "finish_reason": "tool_calls", "message": {"role": "assistant", "content": None,
        "tool_calls": [{"id": "list-1", "type": "function", "function": {
            "name": "list_case_artifacts", "arguments": '{"limit":10}'}}]}}]}


def final_round(citation=None):
    body = {"observations": [], "claims": [], "outcome": "insufficient_data", "reason": "Synthetic metadata only."}
    if citation is not None:
        body.update(observations=[{"text": "Unverified synthetic observation", "coverage": "partial",
                                   "citations": [citation]}], outcome="answered")
    return {"usage": {"prompt_tokens": 20, "completion_tokens": 10}, "choices": [{
        "finish_reason": "stop", "message": {"role": "assistant", "content": json.dumps(body)}}]}


class CaseArtifactListingCoreProof(unittest.TestCase):
    engine = None

    def setUp(self):
        if self.engine is None:
            raise RuntimeError("Main must inject an owned disposable PostgreSQL engine")
        self.baseline = self.ready = None
        self.addCleanup(self.preserve_originals)
        with self.engine.begin() as conn:
            self.assertEqual(migration_at(conn), MIGRATION)
            self.baseline, self.schema = snapshot(conn), schema_projection(conn)
            self.principal_id, self.case_id, self.foreign_case = uuid4(), uuid4(), uuid4()
            self.token_digest = hashlib.sha256(("synthetic-list-composition:" + str(self.principal_id)).encode()).hexdigest()
            conn.execute(text("INSERT INTO principals(id,label,token_hash) VALUES(:p,'synthetic composition',:digest)"),
                         {"p": self.principal_id, "digest": self.token_digest})
            for identifier in (self.case_id, self.foreign_case):
                conn.execute(text("INSERT INTO cases(id,revision,title,objective,policy_profile_ref) "
                                  "VALUES(:c,1,'synthetic composition','','local')"), {"c": identifier})
                conn.execute(text("INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:p,:c,false)"),
                             {"p": self.principal_id, "c": identifier})
            artifact_id = uuid4()
            self.blob_hash = hashlib.sha256(artifact_id.bytes).hexdigest()
            conn.execute(text("INSERT INTO artifacts(id,sha256,bytes) VALUES(:a,:hash,12)"),
                         {"a": artifact_id, "hash": self.blob_hash})
            self.associations = []
            for case, status in ((self.case_id, "committed"), (self.case_id, "pending"),
                                 (self.case_id, "failed"), (self.foreign_case, "committed")):
                identifier = uuid4()
                self.associations.append(identifier)
                conn.execute(text("INSERT INTO artifact_associations(id,case_id,artifact_id,source_id,original_name,"
                                  "media_type,publication_status,stage_name) VALUES(:id,:c,:a,:s,"
                                  "'synthetic-private-name','text/plain',:status,:stage)"),
                             {"id": identifier, "c": case, "a": artifact_id, "s": uuid4(),
                              "status": status, "stage": str(uuid4()) + ".stage"})
        with self.engine.connect() as conn:
            self.ready = snapshot(conn)
        self.assertEqual(self.engine.pool.checkedout(), 0)
        self.principal = PrincipalContext(self.principal_id, self.token_digest)
        reference = CredentialRef.new(testing=True)
        self.profile = Profile(uuid4(), 1, "https://api.deepseek.com/chat/completions", "synthetic-only", reference)
        self.budget = Budget(calls=2, input_tokens=100000, output_tokens=1024, wall_seconds=10,
                             tool_bytes=LIST_PAGE_OVERHEAD + LIST_ITEM_BYTES * 10)
        self.range_reads = []
        def no_admitted_range(*args):
            self.range_reads.append(args)
            raise AssertionError("No range locations admitted")
        # Profile authority is synthetic; actual read grant/token authority is the
        # shipped PostgreSQL listing binder. No configured profile/key proof claimed.
        self.context = ReadOnlyContext(self.case_id, "synthetic-composition-v1", "Metadata only", (),
            no_admitted_range, lambda candidate: candidate == self.profile, lambda: False)

    def preserve_originals(self):
        try:
            if self.baseline is not None:
                with self.engine.connect() as conn:
                    current = snapshot(conn)
                    self.assertTrue(all(not (rows - current[name]) for name, rows in self.baseline.items()),
                                    "Original row multisets changed")
                    self.assertEqual(schema_projection(conn), self.schema, "Original schema changed")
                    if self.ready is not None:
                        self.assertEqual(current, self.ready, "Read-only proof changed fixture rows")
        finally:
            self.assertEqual(self.engine.pool.checkedout(), 0)

    def run_composition(self, responses, after_page=None):
        store = SyntheticStore(self.profile.credential_ref)
        transport = RecordingTransport(responses)
        with self.engine.connect() as conn:
            self.assertEqual(conn.get_isolation_level(), "READ COMMITTED")
            if after_page is not None:
                event.listen(conn, "after_cursor_execute", after_page)
            try:
                result = case_answer(self.context, self.profile, self.budget, store=store, transport=transport,
                    include_artifacts=True, principal=self.principal, connection=conn)
                self.assertFalse(conn.closed)
            finally:
                if after_page is not None:
                    event.remove(conn, "after_cursor_execute", after_page)
        self.assertEqual(self.engine.pool.checkedout(), 0)
        for value in store.values:
            with self.assertRaises(SecretStoreError):
                value.reveal()
        return result, transport, store

    def test_01_real_same_case_published_metadata_tool_roundtrip(self):
        result, transport, store = self.run_composition([listing_round(), final_round()])
        self.assertIsNone(result.error)
        self.assertEqual(result.answer.outcome, "insufficient_data")
        self.assertEqual((result.usage.calls, transport.calls, len(store.values)), (2, 2, 2))
        self.assertEqual((result.usage.input_tokens.value, result.usage.output_tokens.value), (30, 15))
        self.assertEqual(result.usage.tool_bytes, LIST_PAGE_OVERHEAD + LIST_ITEM_BYTES * 10)
        self.assertIsNone(result.usage.cost.value)
        self.assertEqual(len(transport.tool_messages), 1)
        metadata = json.loads(transport.tool_messages[0])
        self.assertEqual([item["id"] for item in metadata["items"]], [str(self.associations[0])])
        self.assertIsNone(metadata["next_cursor"])
        self.assertEqual(set(metadata["items"][0]),
                         {"id", "artifact_id", "source_id", "sha256", "bytes", "media_type", "revision"})
        self.assertNotIn("synthetic-private-name", transport.tool_messages[0])
        self.assertEqual(self.range_reads, [])

    def test_02_listing_never_grants_unadmitted_range_or_citation(self):
        # Probe the exact listed association, not an unrelated random identity:
        # metadata disclosure must not promote that ID into an admitted location.
        unadmitted = self.associations[0]
        range_round = listing_round()
        function = range_round["choices"][0]["message"]["tool_calls"][0]["function"]
        function.update(name="read_evidence_range", arguments=json.dumps({"location_id": str(unadmitted),
            "expected_sha256": self.blob_hash, "start_byte": 0, "end_byte": 4}))
        for second in (range_round, final_round({"location_id": str(self.associations[0]),
                                                "expected_sha256": self.blob_hash})):
            result, transport, store = self.run_composition([listing_round(), second])
            self.assertEqual(result.error, "forbidden")
            self.assertIsNone(result.answer)
            self.assertEqual((transport.calls, len(store.values)), (2, 2))
            self.assertEqual(self.range_reads, [])

    def test_03_committed_grant_revocation_at_page_disclosure_boundary(self):
        mutations = []
        def revoke(connection, cursor, statement, parameters, context, many):
            if mutations or "cursor_anchor_valid" not in statement:
                return
            with self.engine.begin() as other:
                count = other.execute(text("DELETE FROM case_grants WHERE principal_id=:p AND case_id=:c"),
                                      {"p": self.principal_id, "c": self.case_id}).rowcount
                self.assertEqual(count, 1)
            mutations.append("committed")
        try:
            result, transport, store = self.run_composition([listing_round(), final_round()], after_page=revoke)
            self.assertEqual(mutations, ["committed"])
            self.assertEqual(result.error, "forbidden")
            self.assertIsNone(result.answer)
            self.assertEqual((transport.calls, len(store.values), result.usage.calls), (1, 1, 1))
            self.assertEqual(transport.tool_messages, [])
            self.assertEqual((result.usage.input_tokens.value, result.usage.output_tokens.value), (10, 5))
            self.assertEqual(self.range_reads, [])
            with self.engine.connect() as conn:
                self.assertEqual(conn.execute(text("SELECT count(*) FROM case_grants WHERE principal_id=:p AND case_id=:c"),
                                              {"p": self.principal_id, "c": self.case_id}).scalar_one(), 0)
        finally:
            # Restore only this fixture's exact previously present read-only grant.
            if mutations:
                with self.engine.begin() as conn:
                    conn.execute(text("INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:p,:c,false)"),
                                 {"p": self.principal_id, "c": self.case_id})

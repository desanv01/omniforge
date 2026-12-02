"""Prepared caller-injected PostgreSQL/verified-reader composition proof.

Main owns actual execution and a disposable engine. Import/discovery performs no
IO. Existing synthetic setup is reused without inheriting its test methods.
"""
import json
import unittest
from unittest.mock import patch

from sqlalchemy import text

from adapters.models.contracts import Budget, Profile, ReadOnlyContext
from adapters.secrets.store import CredentialRef, SecretStoreError
from packages.contracts.investigation.exact_search import Snapshot, SuppliedEvidence, search
from services.api.evidence_access import bind_read_range as real_bind_read_range
from services.api.providers.answer import SEARCH_PAGE_BYTES
from services.api.providers.case_investigator import case_answer
from services.api.providers.evidence_search import SelectedEvidence
from tests.integration.core import investigator_search as core_search_fixture
from tests.integration.core.worker_authority import snapshot
from tests.integration.provider.case_artifact_listing import SyntheticStore, RecordingTransport, final_round
from uuid import uuid4


def search_round():
    return {"usage": {"prompt_tokens": 10, "completion_tokens": 5}, "choices": [{
        "finish_reason": "tool_calls", "message": {"role": "assistant", "content": None,
        "tool_calls": [{"id": "search-1", "type": "function", "function": {
            "name": "search_case", "arguments": '{"query":"α","limit":1}'}}]}}]}


class CaseEvidenceSearchCoreProof(unittest.TestCase):
    engine = None
    artifact_root = None
    blob = core_search_fixture.InvestigatorSearchCoreProof.blob

    def setUp(self):
        # Creates only new synthetic rows and a private temporary artifact tree;
        # its cleanup registration resolves this class's preservation assertion.
        core_search_fixture.InvestigatorSearchCoreProof.setUp(self)
        self.current_principal = self.context
        self.profile = Profile(uuid4(), 1, "https://api.deepseek.com/chat/completions",
                               "synthetic-only", CredentialRef.new(testing=True))
        self.range_reads = []
        def no_admitted_read(*args):
            self.range_reads.append(args)
            raise AssertionError("Search must not admit answer ranges")
        self.answer_context = ReadOnlyContext(self.case, "synthetic-search-composition-v1", "Selected metadata only", (),
            no_admitted_read, lambda profile: profile == self.profile, lambda: False)
        self.selection = (SelectedEvidence(self.ids["primary"], 1, self.hashes["primary"],
                                           len(self.contents["primary"])),)
        self.budget = Budget(calls=2, input_tokens=100000, output_tokens=1024,
                             wall_seconds=30, tool_bytes=SEARCH_PAGE_BYTES)
        with self.engine.connect() as conn:
            self.ready = snapshot(conn)
        self.assertEqual(self.engine.pool.checkedout(), 0)

    def preserve_originals(self):
        core_search_fixture.InvestigatorSearchCoreProof.preserve_originals(self)
        if getattr(self, "ready", None) is not None:
            try:
                with self.engine.connect() as conn:
                    self.assertEqual(snapshot(conn), self.ready, "Composition changed durable fixture rows")
                for name, raw in self.contents.items():
                    self.assertEqual(self.blob(name).read_bytes(), raw, "Composition changed synthetic artifact bytes")
            finally:
                self.assertEqual(self.engine.pool.checkedout(), 0)

    def run_composition(self, rounds):
        store, transport = SyntheticStore(self.profile.credential_ref), RecordingTransport(rounds)
        result = case_answer(self.answer_context, self.profile, self.budget, store=store, transport=transport,
            include_search=True, principal=self.current_principal, search_engine=self.engine,
            evidence_root=self.root, search_selection=self.selection)
        self.assertEqual(self.engine.pool.checkedout(), 0)
        for value in store.values:
            with self.assertRaises(SecretStoreError):
                value.reveal()
        self.assertEqual(self.range_reads, [])
        return result, transport, store

    def actual_candidate(self):
        return search(Snapshot(str(self.case), (SuppliedEvidence(str(self.case), str(self.ids["primary"]), 1,
            self.hashes["primary"], len(self.contents["primary"]), self.contents["primary"]),)), "α", limit=1).matches[0]

    def test_01_real_verified_search_composition_metadata_roundtrip(self):
        result, transport, store = self.run_composition([search_round(), final_round()])
        self.assertIsNone(result.error)
        self.assertEqual(result.answer.outcome, "insufficient_data")
        self.assertEqual((transport.calls, len(store.values), result.usage.calls), (2, 2, 2))
        self.assertEqual((result.usage.input_tokens.value, result.usage.output_tokens.value), (30, 15))
        self.assertEqual(result.usage.tool_bytes, SEARCH_PAGE_BYTES)
        self.assertEqual(result.usage.cost.state, "unknown")
        self.assertEqual(len(transport.tool_messages), 1)
        metadata = json.loads(transport.tool_messages[0])
        self.assertTrue(metadata["candidate_only"])
        self.assertEqual(metadata["coverage"], "supplied_snapshot_only")
        match = metadata["matches"][0]
        self.assertEqual((match["association_id"], match["start"], match["end"]), (str(self.ids["primary"]), 0, 2))
        self.assertEqual(match["location_id"], self.actual_candidate().location_id)
        self.assertEqual(metadata["total_matches"], 2)
        for private in (core_search_fixture.PRIVATE_TEXT, "private-search-name", str(self.root), self.digest, "original_bytes"):
            self.assertNotIn(private, transport.tool_messages[0])

    def test_02_actual_candidate_is_not_admitted_range_or_citation(self):
        candidate = self.actual_candidate()
        range_round = search_round()
        function = range_round["choices"][0]["message"]["tool_calls"][0]["function"]
        function.update(name="read_evidence_range", arguments=json.dumps({"location_id": candidate.location_id,
            "expected_sha256": candidate.sha256, "start_byte": candidate.start, "end_byte": candidate.end}))
        for second in (range_round, final_round({"location_id": candidate.location_id,
                                                "expected_sha256": candidate.sha256})):
            result, transport, store = self.run_composition([search_round(), second])
            self.assertEqual(result.error, "forbidden")
            self.assertIsNone(result.answer)
            self.assertEqual((transport.calls, len(store.values)), (2, 2))
            self.assertEqual(self.answer_context.locations, ())

    def test_03_actual_last_verified_read_grant_revocation_prevents_disclosure(self):
        mutations, reads = [], []
        def interleave(engine, root, principal_id, case_id):
            self.assertIs(engine, self.engine)
            self.assertEqual((root, principal_id, case_id), (self.root, self.principal, self.case))
            actual = real_bind_read_range(engine, root, principal_id, case_id)
            def read(*args):
                raw = actual(*args)  # Real SQL, file read and full size/hash verification.
                self.assertEqual(raw, self.contents["primary"])
                reads.append(args)
                with self.engine.begin() as conn:
                    self.assertEqual(conn.execute(text("DELETE FROM case_grants WHERE principal_id=:p AND case_id=:c"),
                        {"p": self.principal, "c": self.case}).rowcount, 1)
                mutations.append("committed")
                return raw
            return read
        try:
            with patch("services.api.investigator_search.bind_read_range", side_effect=interleave):
                result, transport, store = self.run_composition([search_round(), final_round()])
            self.assertEqual(mutations, ["committed"])
            self.assertEqual(len(reads), 1)
            self.assertEqual(result.error, "forbidden")
            self.assertIsNone(result.answer)
            self.assertEqual((result.usage.calls, transport.calls, len(store.values)), (1, 1, 1))
            self.assertEqual(result.usage.tool_bytes, SEARCH_PAGE_BYTES)
            self.assertEqual(transport.tool_messages, [])
            with self.engine.connect() as conn:
                self.assertEqual(conn.execute(text("SELECT count(*) FROM case_grants WHERE principal_id=:p AND case_id=:c"),
                    {"p": self.principal, "c": self.case}).scalar_one(), 0)
        finally:
            if mutations:
                # Restore only this fixture's exact prior read-only grant.
                with self.engine.begin() as conn:
                    conn.execute(text("INSERT INTO case_grants(principal_id,case_id,can_write) VALUES(:p,:c,false)"),
                                 {"p": self.principal, "c": self.case})

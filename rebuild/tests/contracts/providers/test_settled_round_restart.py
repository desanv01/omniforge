"""Real round + real synthetic SQLite consume; independent fake read provenance."""
from copy import deepcopy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from uuid import uuid4

from adapters.models.contracts import Budget, Location, Profile, ReadOnlyContext
from adapters.models.mock import ScriptedMock
from adapters.secrets.store import CredentialRef, SecretValue
from infra.investigation.settled_checkpoint_store import SettledCheckpointStore
from packages.contracts.investigation.exact_search import Snapshot, SuppliedEvidence, search
from services.api.providers.answer import CaseEvidenceSearch, answer
from services.api.providers.evidence_search import SelectedEvidence, bind_evidence_search
from services.api.providers.settled_investigator_checkpoint import InvestigatorCheckpointBinding, binding_digest
from services.api.providers import settled_round_restart as restart
from services.api.streams import PrincipalContext


def round_response(calls, prompt=10, output=5):
    return {"usage": {"prompt_tokens": prompt, "completion_tokens": output}, "choices": [{"finish_reason": "tool_calls",
        "message": {"role": "assistant", "content": None, "tool_calls": calls}}]}


def call(identifier, name, args):
    return {"id": identifier, "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}


class FakeSecrets:
    def __init__(self):
        self.calls = 0
    def get(self, reference):
        self.calls += 1
        return SecretValue(b"unused-synthetic-Lab17")


class RoundRestartTests(unittest.TestCase):
    def setUp(self):
        self.principal = PrincipalContext(uuid4(), "e" * 64)
        self.case, self.operation = uuid4(), uuid4()
        self.domain, self.now, self.allowed = "a" * 64, 0, True
        self.clock = lambda: restart.ClockObservation(self.domain, self.now)
        self.raw = (b"asset=lab-17\nmode=observe\nalert=threshold\n", b"asset=lab-17\nmode=unconfirmed\n")
        self.locations = tuple(Location(id=uuid4(), association_id=uuid4(), artifact_id=uuid4(),
            sha256=hashlib.sha256(raw).hexdigest(), start_byte=13, end_byte=end)
            for raw, end in zip(self.raw, (25, 29)))
        self.selection = tuple(SelectedEvidence(loc.association_id, 1, loc.sha256, len(raw))
                               for loc, raw in zip(self.locations, self.raw))
        self.budget = Budget(calls=3, input_tokens=100000, output_tokens=1536, wall_seconds=30, tool_bytes=65564)
        self.profile = Profile(uuid4(), 1, "https://api.deepseek.com/chat/completions", "synthetic-Lab17",
                               CredentialRef.new(testing=True))
        self.binding = InvestigatorCheckpointBinding(self.operation, self.principal.principal_id, self.case, 1,
            self.selection, self.profile.id, 1, self.budget, 0, 30000, "1"*64, "2"*64, "3"*64, "4"*64)
        self.provenance, self.reads = [], []
        def read(association, digest, start, end):
            index = next(i for i, location in enumerate(self.locations) if location.association_id == association)
            location, raw = self.locations[index], self.raw[index]
            self.assertEqual((digest, start, end), (location.sha256, location.start_byte, location.end_byte))
            self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
            value = raw[start:end]
            self.reads.append((association, start, end))
            self.provenance.append(restart.VerifiedReadReceipt(self.operation, self.transport.calls,
                "read-"+str(index), 1, location, hashlib.sha256(value).hexdigest()))
            return value
        self.context = ReadOnlyContext(self.case, "supplied-Lab17-v1", "Compare supplied mode observations; keep uncertainty",
            self.locations, read, lambda profile: self.allowed and profile == self.profile, lambda: False)
        snapshot = Snapshot(str(self.case), tuple(SuppliedEvidence(str(self.case), str(location.association_id), 1,
            location.sha256, len(raw), raw) for location, raw in zip(self.locations, self.raw)))
        self.search = CaseEvidenceSearch(self.case, bind_evidence_search(self.case, self.selection,
            authorize=lambda: self.allowed, search_selected=lambda query, **kwargs: search(snapshot, query, **kwargs)))
        first = round_response([call("search-1", "search_case", {"query": "mode", "limit": 2})])
        second = round_response([call("read-"+str(i), "read_evidence_range", {"location_id": str(loc.id),
            "expected_sha256": loc.sha256, "start_byte": loc.start_byte, "end_byte": loc.end_byte})
            for i, loc in enumerate(self.locations)], prompt=20, output=10)
        last = {"usage": {"prompt_tokens": 30, "completion_tokens": 15}, "choices": [{"finish_reason": "stop", "message": {
            "role": "assistant", "content": json.dumps({"observations": [{"text": "Supplied mode observations differ; unverified",
            "citations": [{"location_id": str(loc.id), "expected_sha256": loc.sha256} for loc in self.locations]}],
            "claims": [], "outcome": "answered", "reason": "Synthetic supplied evidence only; configuration remains uncertain"})}}]}
        self.trace = [first, second, last]
        self.transport, self.secrets = ScriptedMock(deepcopy(self.trace)), FakeSecrets()
        self.connections = []
        self.temporary = tempfile.TemporaryDirectory(prefix="omniforge-Lab17-restart-")
        self.addCleanup(self.temporary.cleanup)
        self.path = Path(self.temporary.name) / "checkpoint.sqlite"
        self.addCleanup(self.close_connections)
        self.checkpoints = self.open_store()

    def close_connections(self):
        for connection in self.connections:
            connection.close()

    def open_store(self):
        connection = sqlite3.connect(self.path)
        self.connections.append(connection)
        return SettledCheckpointStore(connection)

    def authority(self, principal, binding):
        return self.allowed and principal == self.principal and binding_digest(binding) == binding_digest(self.binding)

    def receipts(self, query):
        self.assertEqual(query.operation_id, self.operation)
        return tuple(value for value in self.provenance if value.round_seq <= query.step)

    def advance(self, owned):
        return restart.advance_owned_round(owned, self.principal, self.binding, self.context, self.profile, self.budget,
            current_authority=self.authority, clock_observer=self.clock, store=self.secrets,
            transport=self.transport, evidence_search=self.search)

    def cut(self):
        owned = restart.start_owned_round(self.binding, clock_observer=self.clock)
        self.assertIsNone(self.advance(owned).result)
        self.assertIsNone(self.advance(owned).result)
        return owned

    def record(self, owned, generation=1):
        return restart.record_owned_round(self.checkpoints, owned, self.principal, self.binding, self.context,
            self.profile, self.budget, checkpoint_id=uuid4(), state_reference=uuid4(), generation=generation,
            current_authority=self.authority, clock_observer=self.clock, read_receipts=self.receipts,
            evidence_search=self.search)

    def resume(self, receipt, query, **changes):
        options = dict(current_authority=self.authority, clock_observer=self.clock, read_receipts=self.receipts,
                       store=self.secrets, transport=self.transport, evidence_search=self.search)
        options.update(changes)
        return restart.consume_and_advance(self.checkpoints, query, receipt, self.principal, self.binding,
            self.context, self.profile, self.budget, **options)

    def refused(self, callback):
        before = (self.transport.calls, self.secrets.calls, len(self.reads))
        with self.assertRaises(restart.RoundRestartError) as caught:
            callback()
        self.assertEqual((self.transport.calls, self.secrets.calls, len(self.reads)), before)
        self.assertNotIn("PRIVATE", str(caught.exception))
        return caught.exception

    def test_real_two_round_cut_file_reopen_once_consumption_then_real_final_round(self):
        owned = self.cut()
        receipt, query = self.record(owned)
        self.assertEqual((self.transport.calls, len(self.reads), receipt.usage.calls, receipt.usage.tool_bytes), (2, 2, 2, 65564))
        body = self.connections[-1].execute("SELECT body FROM checkpoints").fetchone()[0]
        decoded = json.loads(body)
        self.assertNotIn("seen", decoded)
        for private in (self.profile.credential_ref.value, self.principal.token_digest, "unused-synthetic-Lab17"):
            self.assertNotIn(private, body.decode())
        self.checkpoints.close()
        self.connections[-1].close()
        self.checkpoints = self.open_store()
        self.now = 1
        resumed = self.resume(receipt, query)
        self.assertIsNone(resumed.result.error)
        self.assertEqual((self.transport.calls, len(self.reads), resumed.result.usage.calls), (3, 2, 3))
        self.assertEqual((resumed.result.usage.input_tokens.value, resumed.result.usage.output_tokens.value), (60, 30))
        self.assertEqual(resumed.result.usage.tool_bytes, 65564)
        self.assertEqual(resumed.round.state.started, 0)
        self.assertEqual(set(resumed.round.state.seen), {location.id for location in self.locations})
        self.refused(lambda: self.resume(receipt, query))
        self.assertEqual(self.connections[-1].execute("SELECT consumed FROM checkpoints").fetchone()[0], 1)

    def test_normal_real_answer_and_restarted_result_usage_are_equal(self):
        receipt, query = self.record(self.cut())
        restarted = self.resume(receipt, query).result
        self.transport = ScriptedMock(deepcopy(self.trace))
        self.reads.clear()
        self.provenance.clear()
        baseline = answer(self.context, self.profile, self.budget, store=FakeSecrets(), transport=self.transport,
                          clock=lambda: 0, evidence_search=self.search)
        self.assertEqual(restarted, baseline)

    def test_missing_wrong_domain_expired_or_rebased_clock_never_dispatch(self):
        receipt, query = self.record(self.cut())
        for callback in (None, lambda: restart.ClockObservation("b"*64, 1),
                         lambda: restart.ClockObservation(self.domain, 30),
                         lambda: restart.ClockObservation(self.domain, -1)):
            self.refused(lambda: self.resume(receipt, query, clock_observer=callback))

    def test_missing_or_tampered_independent_read_receipts_consumes_but_never_dispatches(self):
        receipt, query = self.record(self.cut())
        self.refused(lambda: self.resume(receipt, query, read_receipts=lambda query: ()))
        self.assertEqual(self.connections[-1].execute("SELECT consumed FROM checkpoints").fetchone()[0], 1)
        self.refused(lambda: self.resume(receipt, query))

    def test_search_candidates_and_serialized_seen_cannot_create_provenance(self):
        owned = self.cut()
        actual = self.provenance[0]
        self.provenance[0] = replace(actual, location=actual.location.model_copy(update={"id": uuid4()}))
        self.refused(lambda: self.record(owned))
        self.assertEqual(self.connections[-1].execute("SELECT count(*) FROM checkpoints").fetchone()[0], 0)
        self.provenance[0] = actual
        owned.state.seen += (uuid4(),)
        self.refused(lambda: self.record(owned))

    def test_corrupt_foreign_or_newer_exact_head_is_not_adopted(self):
        receipt, query = self.record(self.cut())
        self.refused(lambda: self.resume(receipt, replace(query, operation_id=uuid4())))
        self.refused(lambda: self.resume(receipt, replace(query, generation=2)))
        self.connections[-1].execute("UPDATE checkpoints SET body=? WHERE checkpoint_id=?", (b"PRIVATE corrupt body", str(query.checkpoint_id)))
        self.connections[-1].commit()
        self.refused(lambda: self.resume(receipt, query))

    def test_current_authority_revocation_and_unknown_inflight_states_refuse(self):
        owned = self.cut()
        receipt, query = self.record(owned)
        self.allowed = False
        self.refused(lambda: self.resume(receipt, query))
        self.allowed = True
        for field in ("in_progress", "unsettled"):
            setattr(owned.state, field, True)
            self.refused(lambda: self.record(owned))
            setattr(owned.state, field, False)
        self.assertEqual(self.connections[-1].execute("SELECT consumed FROM checkpoints").fetchone()[0], 0)

    def test_actual_newer_head_and_closed_body_injection_refuse(self):
        receipt, query = self.record(self.cut())
        body = self.connections[-1].execute("SELECT body FROM checkpoints").fetchone()[0]
        # The store enforces a real next step for its newer head. This synthetic
        # metadata head is deliberately never adopted or dispatched by the bridge.
        newer = replace(receipt, checkpoint_id=uuid4(), state_reference=uuid4(), generation=2,
                        step=3, usage=replace(receipt.usage, calls=3))
        self.checkpoints.record_settled(newer, body)
        self.refused(lambda: self.resume(receipt, query))
        changed = json.loads(body)
        changed["seen"] = [str(location.id) for location in self.locations]
        with self.assertRaises(restart.RoundRestartError):
            restart._safe(restart._decode, restart._json(changed))

    def test_revocation_during_independent_proof_prevents_next_dispatch(self):
        receipt, query = self.record(self.cut())
        def revoke(actual):
            receipts = self.receipts(actual)
            self.allowed = False
            return receipts
        self.refused(lambda: self.resume(receipt, query, read_receipts=revoke))
        self.assertEqual(self.connections[-1].execute("SELECT consumed FROM checkpoints").fetchone()[0], 1)

    def test_current_cancellation_uses_real_terminal_without_dispatch(self):
        receipt, query = self.record(self.cut())
        self.context = replace(self.context, canceled=lambda: True)
        before = (self.transport.calls, self.secrets.calls, len(self.reads))
        result = self.resume(receipt, query).result
        self.assertEqual(result.error, "canceled")
        self.assertEqual((self.transport.calls, self.secrets.calls, len(self.reads)), before)
        self.assertEqual(result.usage, receipt.usage)

    def test_post_secret_profile_callback_revocation_denies_restored_dispatch(self):
        receipt, query = self.record(self.cut())
        before = (self.transport.calls, self.secrets.calls, len(self.reads))
        observed = []
        def revoke_after_secret(candidate):
            self.assertEqual(candidate, self.profile)
            observed.append(self.secrets.calls)
            if self.secrets.calls > before[1]:
                self.allowed = False
            return True  # Stale profile observation must not override revocation.
        self.context = replace(self.context, authorize_profile=revoke_after_secret)
        result = self.resume(receipt, query).result
        self.assertEqual(result.error, "forbidden")
        self.assertEqual(observed, [before[1], before[1] + 1])
        self.assertEqual((self.transport.calls, self.secrets.calls, len(self.reads)),
                         (before[0], before[1] + 1, before[2]))
        self.assertEqual(result.usage.calls, receipt.usage.calls)
        self.assertEqual(result.usage.input_tokens, receipt.usage.input_tokens)
        self.assertEqual(result.usage.output_tokens, receipt.usage.output_tokens)
        self.assertEqual(result.usage.tool_bytes, receipt.usage.tool_bytes)
        self.assertEqual(result.usage.known_input_subtotal, receipt.usage.known_input_subtotal)
        self.assertEqual(result.usage.known_output_subtotal, receipt.usage.known_output_subtotal)
        # Preserve the shipped conservative reservation made before secret lookup.
        self.assertGreater(result.usage.reserved_input, receipt.usage.reserved_input)
        self.assertGreater(result.usage.reserved_output, receipt.usage.reserved_output)
        self.assertGreaterEqual(result.usage.charged_input, receipt.usage.charged_input)
        self.assertGreaterEqual(result.usage.charged_output, receipt.usage.charged_output)
        self.assertEqual(self.connections[-1].execute("SELECT consumed FROM checkpoints").fetchone()[0], 1)
        self.allowed = True
        self.refused(lambda: self.resume(receipt, query))

    def test_forged_callback_diagnostics_are_fixed_unavailable(self):
        receipt, query = self.record(self.cut())
        def fail(query):
            raise restart.RoundRestartError("PRIVATE forged code")
        failure = self.refused(lambda: self.resume(receipt, query, read_receipts=fail))
        self.assertEqual(failure.code, "unavailable")
        self.assertIsNone(failure.__context__)
        self.assertIsNone(failure.__cause__)

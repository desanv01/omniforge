from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from uuid import uuid4

from adapters.models.contracts import Budget, Profile, ReadOnlyContext
from adapters.models.mock import ScriptedMock
from adapters.secrets.store import CredentialRef, SecretValue, SecretStoreError
from services.api.contracts import ArtifactAssociation
from services.api.investigator_artifacts import AUTHORITY_SQL, PAGE_SQL
from services.api.providers.case_investigator import case_answer
from services.api.providers.answer import LIST_PAGE_OVERHEAD, LIST_ITEM_BYTES
from services.api.providers.answer import SEARCH_PAGE_BYTES
from services.api.providers.evidence_search import SelectedEvidence
from services.api.investigator_search import SELECTION_SQL
from packages.contracts.investigation.exact_search import Snapshot, SuppliedEvidence, search
from services.api.streams import PrincipalContext


class FakeStore:
    def __init__(self):
        self.values = []

    def get(self, ref):
        value = SecretValue(b"unused-synthetic")
        self.values.append(value)
        return value


class Result:
    def __init__(self, scalar=None, records=()):
        self.scalar, self.records = scalar, records

    def scalar_one_or_none(self):
        return self.scalar

    def mappings(self):
        return self

    def fetchmany(self, count):
        return list(self.records[:count])

    def close(self):
        pass


class SearchEngine:
    """Per-observation synthetic connections; no SQLAlchemy engine or file IO."""
    def __init__(self, principal, case_id, association, digest, size):
        self.principal, self.case_id = principal, case_id
        self.allowed, self.invalidated, self.isolation = True, False, "READ COMMITTED"
        self.checkouts = self.getters = self.opened = 0
        self.operations = []
        self.record = {"case_id": case_id, "association_id": association, "revision": 1,
                       "publication_status": "committed", "sha256": digest, "bytes": size}

    def connect(self):
        engine = self
        class Observation:
            closed = False
            @property
            def invalidated(self):
                return engine.invalidated
            def __enter__(self):
                engine.checkouts += 1
                engine.opened += 1
                return self
            def __exit__(self, *args):
                engine.checkouts -= 1
                self.closed = True
            def get_isolation_level(self):
                engine.getters += 1
                return engine.isolation
            def execute(self, statement, parameters):
                sql = str(statement)
                engine.operations.append((sql, parameters.copy()))
                assert parameters["principal"] == engine.principal.principal_id
                assert parameters["token"] == engine.principal.token_digest
                assert parameters["case"] == engine.case_id
                if sql == AUTHORITY_SQL:
                    return Result(scalar=engine.principal.principal_id if engine.allowed else None)
                assert sql == SELECTION_SQL
                if not engine.allowed:
                    return Result(records=[])
                if not parameters["selected"]:
                    return Result(records=[{key: engine.case_id if key == "case_id" else None
                                            for key in engine.record}])
                assert parameters["selected"] == [engine.record["association_id"]]
                return Result(records=[engine.record.copy()])
        return Observation()


class FakeConnection:
    closed = False
    invalidated = False
    isolation = "READ COMMITTED"

    def __init__(self, principal, case_id, row):
        self.principal, self.case_id, self.row = principal, case_id, row
        self.allowed = True
        self.operations = []
        self.on_page = lambda: None

    def get_isolation_level(self):
        return self.isolation

    def execute(self, statement, parameters):
        sql = str(statement)
        self.operations.append((sql, dict(parameters)))
        if sql == AUTHORITY_SQL:
            assert parameters == {"principal": self.principal.principal_id,
                                  "token": self.principal.token_digest, "case": self.case_id}
            return Result(scalar=self.principal.principal_id if self.allowed else None)
        assert sql == PAGE_SQL
        assert parameters["case"] == self.case_id
        self.on_page()
        return Result(records=[{"cursor_anchor_valid": True, **self.row.model_dump()}])

    def commit(self):
        raise AssertionError("Composition must not commit")

    def close(self):
        raise AssertionError("Composition must not close caller connection")


def listing_round():
    return {"usage": {"prompt_tokens": 10, "completion_tokens": 5}, "choices": [{
        "finish_reason": "tool_calls", "message": {"role": "assistant", "content": None,
        "tool_calls": [{"id": "list-1", "type": "function", "function": {
            "name": "list_case_artifacts", "arguments": '{"limit":1}'}}]}}]}


def final_round():
    return {"usage": {"prompt_tokens": 20, "completion_tokens": 10}, "choices": [{
        "finish_reason": "stop", "message": {"role": "assistant", "content": json.dumps({
            "observations": [], "claims": [], "outcome": "insufficient_data", "reason": "Metadata only."})}}]}


def search_round():
    response = listing_round()
    response["choices"][0]["message"]["tool_calls"][0]["function"].update(
        name="search_case", arguments='{"query":"ana","limit":1}')
    return response


class CaseInvestigatorTests(unittest.TestCase):
    def setUp(self):
        self.principal = PrincipalContext(uuid4(), "a" * 64)
        self.case = uuid4()
        self.row = ArtifactAssociation(id=uuid4(), case_id=self.case, artifact_id=uuid4(), source_id=uuid4(),
            sha256="b" * 64, bytes=4, media_type="text/plain", original_name="private-name", revision=1,
            publication_status="committed", imported_at=datetime.now(timezone.utc))
        self.connection = FakeConnection(self.principal, self.case, self.row)
        self.profile = Profile(uuid4(), 1, "https://api.deepseek.com/chat/completions",
                               "synthetic-only", CredentialRef.new(testing=True))
        self.context = ReadOnlyContext(self.case, "synthetic-v1", "Metadata only", (),
            lambda *args: self.fail("No ranges admitted"), lambda profile: profile == self.profile, lambda: False)
        self.budget = Budget(calls=2, input_tokens=100000, output_tokens=1024, wall_seconds=5,
                             tool_bytes=LIST_PAGE_OVERHEAD + LIST_ITEM_BYTES)
        self.store = FakeStore()

    def run_case(self, responses, **kwargs):
        self.transport = ScriptedMock(responses)
        return case_answer(kwargs.pop("context", self.context), self.profile, kwargs.pop("budget", self.budget),
            store=self.store, transport=self.transport, **kwargs)

    def test_actual_binder_fake_transport_round_trip_same_case_and_principal(self):
        captured = []
        class InspectingTransport(ScriptedMock):
            def complete(self, profile, secret, payload, timeout):
                captured.extend(message["content"] for message in payload["messages"] if message["role"] == "tool")
                return super().complete(profile, secret, payload, timeout)
        transport = InspectingTransport([listing_round(), final_round()])
        result = case_answer(self.context, self.profile, self.budget, store=self.store, transport=transport,
            include_artifacts=True, principal=self.principal, connection=self.connection)
        self.assertIsNone(result.error)
        self.assertEqual(result.usage.calls, 2)
        self.assertEqual(result.usage.input_tokens.value, 30)
        self.assertEqual(json.loads(captured[0])["items"][0]["id"], str(self.row.id))
        self.assertNotIn("private-name", captured[0])
        self.assertEqual(sum(sql == PAGE_SQL for sql, _ in self.connection.operations), 1)
        self.assertFalse(self.connection.closed)
        for value in self.store.values:
            with self.assertRaises(SecretStoreError):
                value.reveal()

    def test_default_opt_out_never_uses_connection_or_enables_listing(self):
        result = self.run_case([listing_round()], principal=self.principal, connection=self.connection)
        self.assertEqual(result.error, "unsupported")
        self.assertEqual(self.connection.operations, [])

    def test_invalid_bound_inputs_fail_before_store_and_model(self):
        for extra in ({"principal": None}, {"principal": {"principal_id": str(self.principal.principal_id)}},
                      {"connection": None}, {"include_artifacts": "yes"},
                      {"context": replace(self.context, case_id=str(self.case))}):
            options = {"include_artifacts": True, "principal": self.principal, "connection": self.connection, **extra}
            result = self.run_case([], **options)
            self.assertEqual((result.error, result.usage.calls), ("forbidden", 0))
            self.assertEqual(self.store.values, [])
        self.connection.isolation = "SERIALIZABLE"
        result = self.run_case([], include_artifacts=True, principal=self.principal, connection=self.connection)
        self.assertEqual(result.error, "forbidden")
        self.assertEqual(self.connection.operations, [])

    def test_revocation_and_foreign_page_cannot_return_metadata(self):
        self.connection.allowed = False
        result = self.run_case([listing_round()], include_artifacts=True,
                               principal=self.principal, connection=self.connection)
        self.assertEqual(result.error, "forbidden")
        self.assertEqual(sum(sql == PAGE_SQL for sql, _ in self.connection.operations), 0)
        self.connection.allowed = True
        self.connection.row = self.row.model_copy(update={"case_id": uuid4()})
        result = self.run_case([listing_round()], include_artifacts=True,
                               principal=self.principal, connection=self.connection)
        self.assertEqual(result.error, "tool_failure")

    def test_revocation_or_cancellation_during_page_stops_next_dispatch(self):
        self.connection.on_page = lambda: setattr(self.connection, "allowed", False)
        result = self.run_case([listing_round()], include_artifacts=True,
                               principal=self.principal, connection=self.connection)
        self.assertEqual((result.error, self.transport.calls), ("forbidden", 1))
        self.connection.allowed = True
        canceled = [False]
        self.connection.on_page = lambda: canceled.__setitem__(0, True)
        result = self.run_case([listing_round()], include_artifacts=True, principal=self.principal,
                               connection=self.connection, context=replace(self.context, canceled=lambda: canceled[0]))
        self.assertEqual((result.error, self.transport.calls), ("canceled", 1))

    def test_listing_does_not_make_synthetic_citation_eligible(self):
        last = final_round()
        last["choices"][0]["message"]["content"] = json.dumps({"observations": [{"text": "Unverified",
            "citations": [{"location_id": str(self.row.id), "expected_sha256": self.row.sha256}], "coverage": "partial"}],
            "claims": [], "outcome": "answered", "reason": "Metadata is not evidence."})
        result = self.run_case([listing_round(), last], include_artifacts=True,
                               principal=self.principal, connection=self.connection)
        self.assertEqual(result.error, "forbidden")
        self.assertFalse(self.connection.closed)

    def test_invalidated_connection_denies_before_isolation_getter(self):
        self.connection.invalidated = True
        getter_calls = []
        def forbidden_getter():
            getter_calls.append(True)
            raise RuntimeError("Isolation observation is forbidden")
        self.connection.get_isolation_level = forbidden_getter
        result = self.run_case([], include_artifacts=True,
                               principal=self.principal, connection=self.connection)
        self.assertEqual((result.error, result.usage.calls), ("forbidden", 0))
        self.assertEqual(self.transport.calls, 0)
        self.assertEqual(self.store.values, [])
        self.assertEqual(self.connection.operations, [])
        self.assertEqual(getter_calls, [])

    def prepare_search(self):
        self.search_raw = b"banana"
        self.search_hash = hashlib.sha256(self.search_raw).hexdigest()
        self.selected = SelectedEvidence(self.row.id, 1, self.search_hash, len(self.search_raw))
        self.engine = SearchEngine(self.principal, self.case, self.row.id, self.search_hash, len(self.search_raw))
        self.root = Path.cwd() / "synthetic-unused-root"
        self.search_reads, self.reader_bindings = [], []
        self.on_search_read = lambda: None
        def bind_reader(engine, root, principal_id, case_id):
            self.reader_bindings.append((engine, root, principal_id, case_id))
            def read(association, digest, start, end):
                self.search_reads.append((association, digest, start, end))
                self.assertEqual((association, digest, start, end),
                                 (self.row.id, self.search_hash, 0, len(self.search_raw)))
                self.on_search_read()
                return self.search_raw
            return read
        self.reader_patch = patch("services.api.investigator_search.bind_read_range", side_effect=bind_reader)
        self.reader_patch.start()
        self.addCleanup(self.reader_patch.stop)
        self.options = {"include_search": True, "principal": self.principal, "search_engine": self.engine,
            "evidence_root": self.root, "search_selection": (self.selected,),
            "budget": self.budget.model_copy(update={"tool_bytes": SEARCH_PAGE_BYTES})}

    def test_search_actual_binders_fake_reader_transport_fixed_principal_case_root(self):
        self.prepare_search()
        result = self.run_case([search_round(), final_round()], **self.options)
        self.assertIsNone(result.error)
        self.assertEqual((result.usage.calls, result.usage.tool_bytes), (2, SEARCH_PAGE_BYTES))
        self.assertEqual(result.usage.input_tokens.value, 30)
        self.assertEqual(self.reader_bindings, [(self.engine, self.root, self.principal.principal_id, self.case)])
        self.assertEqual(len(self.search_reads), 1)
        self.assertGreater(sum(sql == AUTHORITY_SQL for sql, _ in self.engine.operations), 4)
        self.assertEqual(self.engine.checkouts, 0)
        for value in self.store.values:
            with self.assertRaises(SecretStoreError):
                value.reveal()

    def test_search_default_opt_out_ignores_engine_and_does_not_advertise(self):
        result = self.run_case([search_round()], principal=self.principal, search_engine=object(),
                               evidence_root=object(), search_selection=object())
        self.assertEqual(result.error, "unsupported")
        self.assertEqual(self.connection.operations, [])

    def test_search_invalid_inputs_fail_before_store_model_and_observation(self):
        self.prepare_search()
        for changes in ({"include_search": 1}, {"principal": None}, {"evidence_root": Path("relative")},
            {"evidence_root": str(self.root)}, {"search_engine": None}, {"search_selection": [self.selected]},
            {"search_selection": (replace(self.selected, sha256="private"),)},
            {"search_selection": (replace(self.selected, declared_bytes=True),)},
            {"search_selection": (self.selected, self.selected)}, {"search_selection": (object(),)}):
            result = self.run_case([], **{**self.options, **changes})
            self.assertEqual((result.error, result.usage.calls), ("forbidden", 0))
            self.assertEqual(self.store.values, [])
            self.assertEqual(self.engine.opened, 0)

    def test_search_fresh_grant_and_invalidated_observation_before_secret(self):
        self.prepare_search()
        self.engine.allowed = False
        result = self.run_case([], **self.options)
        self.assertEqual((result.error, result.usage.calls), ("forbidden", 0))
        self.assertEqual(self.search_reads, [])
        self.assertEqual(self.store.values, [])
        self.engine.allowed = True
        self.engine.invalidated = True
        getters = self.engine.getters
        result = self.run_case([], **self.options)
        self.assertEqual(result.error, "forbidden")
        self.assertEqual(self.engine.getters, getters)
        self.assertEqual(self.engine.checkouts, 0)

    def test_search_revocation_or_cancellation_after_verified_read_stops_dispatch(self):
        self.prepare_search()
        self.on_search_read = lambda: setattr(self.engine, "allowed", False)
        result = self.run_case([search_round(), final_round()], **self.options)
        self.assertEqual((result.error, self.transport.calls), ("forbidden", 1))
        self.assertEqual(result.usage.tool_bytes, SEARCH_PAGE_BYTES)
        self.engine.allowed = True
        canceled = [False]
        self.on_search_read = lambda: canceled.__setitem__(0, True)
        result = self.run_case([search_round(), final_round()], context=replace(self.context, canceled=lambda: canceled[0]),
                               **self.options)
        self.assertEqual((result.error, self.transport.calls), ("canceled", 1))
        self.assertEqual(self.engine.checkouts, 0)

    def test_search_metadata_must_match_actual_selected_snapshot(self):
        self.prepare_search()
        for change in ({"revision": 2}, {"sha256": "b" * 64}, {"declared_bytes": 5}):
            result = self.run_case([search_round()], **{**self.options,
                "search_selection": (replace(self.selected, **change),)})
            self.assertEqual(result.error, "tool_failure")
            self.assertEqual(result.usage.calls, 1)
        self.assertEqual(self.engine.checkouts, 0)

    def test_search_and_listing_share_engine_and_preserve_caller_connection(self):
        self.prepare_search()
        self.connection.engine = self.engine
        options = {**self.options, "include_artifacts": True, "connection": self.connection,
            "budget": self.budget.model_copy(update={"calls": 3, "output_tokens": 1536,
                "tool_bytes": SEARCH_PAGE_BYTES + LIST_PAGE_OVERHEAD + LIST_ITEM_BYTES})}
        result = self.run_case([listing_round(), search_round(), final_round()], **options)
        self.assertIsNone(result.error)
        self.assertFalse(self.connection.closed)
        self.assertEqual(self.engine.checkouts, 0)
        result = self.run_case([], **{**options, "search_engine": SearchEngine(
            self.principal, self.case, self.row.id, self.search_hash, len(self.search_raw))})
        self.assertEqual(result.error, "forbidden")

    def test_search_actual_candidate_location_never_becomes_citable(self):
        self.prepare_search()
        page = search(Snapshot(str(self.case), (SuppliedEvidence(str(self.case), str(self.row.id), 1,
            self.search_hash, len(self.search_raw), self.search_raw),)), "ana", limit=1)
        last = final_round()
        last["choices"][0]["message"]["content"] = json.dumps({"observations": [{"text": "Unverified",
            "citations": [{"location_id": page.matches[0].location_id, "expected_sha256": self.search_hash}]}],
            "claims": [], "outcome": "answered", "reason": "Candidate only"})
        result = self.run_case([search_round(), last], **self.options)
        self.assertEqual(result.error, "forbidden")
        self.assertEqual(self.context.locations, ())


if __name__ == "__main__":
    unittest.main()

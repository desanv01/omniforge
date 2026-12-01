from dataclasses import replace
from datetime import datetime, timezone
import json
import unittest
from uuid import uuid4

from adapters.models.contracts import Budget, Profile, ReadOnlyContext
from adapters.models.mock import ScriptedMock
from adapters.secrets.store import CredentialRef, SecretValue, SecretStoreError
from services.api.contracts import ArtifactAssociation
from services.api.investigator_artifacts import AUTHORITY_SQL, PAGE_SQL
from services.api.providers.case_investigator import case_answer
from services.api.providers.answer import LIST_PAGE_OVERHEAD, LIST_ITEM_BYTES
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
        return case_answer(kwargs.pop("context", self.context), self.profile, self.budget,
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


if __name__ == "__main__":
    unittest.main()

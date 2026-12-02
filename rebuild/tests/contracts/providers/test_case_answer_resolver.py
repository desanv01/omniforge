"""Real profile/repository/enrollment logic over fake SQL; no external IO."""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import FrozenInstanceError, fields, replace
from datetime import datetime, timezone
import unittest
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from adapters.models.contracts import Budget
from adapters.models.mock import ScriptedMock
from services.api.errors import Problem
from services.api.investigator_artifacts import AUTHORITY_SQL
from services.api.investigator_search import SELECTION_SQL
from services.api.providers.case_answer_resolver import CASE_SQL, InvestigatorProfilePin, InvestigatorResolver
from services.api.providers.case_answer_route import AnswerRequest
from services.api.providers.case_investigator import case_answer
from services.api.providers.answer import SEARCH_PAGE_BYTES
from services.api.streams import PrincipalContext
from tests.contracts.providers.test_investigator_profile_authority import Engine as ProfileEngine, Connection as ProfileConnection
from tests.contracts.providers.test_case_investigator import FakeStore, final_round, search_round


class Result:
    def __init__(self, value):
        self.value = value
        self.closed = False
    def mappings(self):
        return self
    def one_or_none(self):
        return deepcopy(self.value)
    def scalar_one_or_none(self):
        return self.value
    def fetchmany(self, count):
        return deepcopy(self.value[:count])
    def close(self):
        self.closed = True


class Engine(ProfileEngine):
    def __init__(self):
        super().__init__()
        self.association = uuid4()
        now = datetime.now(timezone.utc)
        self.persisted_case = {"id": self.case, "revision": 2, "title": "Synthetic", "objective": "Pinned objective",
            "policy_profile_ref": "local-read-only-v1", "status": "open", "created_at": now, "updated_at": now}
        import hashlib
        self.raw = b"banana"
        self.selected = {"case_id": self.case, "association_id": self.association, "revision": 1,
            "publication_status": "committed", "sha256": hashlib.sha256(self.raw).hexdigest(), "bytes": len(self.raw)}
        self.row.update(calls=3, input_tokens=100000, output_tokens=1536, tool_bytes=SEARCH_PAGE_BYTES, wall_seconds=5)
        self.connections, self.results = [], []
        self.commits = self.rollbacks = self.getters = 0
        self.invalidated = False
        self.invalidate_after_case = False

    @contextmanager
    def begin(self):
        engine = self
        class Connection(ProfileConnection):
            def get_isolation_level(self):
                engine.getters += 1
                return "READ COMMITTED"
            def execute(self, statement, params):
                sql = str(statement)
                if sql == CASE_SQL:
                    engine.calls.append((sql, dict(params)))
                    value = engine.persisted_case if params["id"] == engine.case else None
                    if engine.invalidate_after_case:
                        self.invalidated = True
                elif sql == SELECTION_SQL:
                    engine.calls.append((sql, dict(params)))
                    assert params["principal"] == engine.principal and params["case"] == engine.case
                    if params["token"] != engine.token_hash or engine.grant is None:
                        value = []
                    elif not params["selected"]:
                        value = [{key: engine.case if key == "case_id" else None for key in engine.selected}]
                    elif params["selected"] == [engine.association]:
                        value = [engine.selected]
                    else:
                        value = []
                elif sql == AUTHORITY_SQL:
                    engine.calls.append((sql, dict(params)))
                    value = engine.principal if params["token"] == engine.token_hash and engine.grant is not None else None
                else:
                    return super().execute(statement, params)
                result = Result(value)
                engine.results.append(result)
                return result
        conn = Connection(self)
        conn.closed, conn.invalidated = False, self.invalidated
        self.connections.append(conn)
        self.checkouts += 1
        try:
            yield conn
        except BaseException:
            self.rollbacks += 1
            raise
        else:
            self.commits += 1
        finally:
            conn.closed = True
            self.checkouts -= 1

    def connect(self):
        return self.begin()


class CaseAnswerResolverTests(unittest.TestCase):
    def setUp(self):
        self.engine = Engine()
        self.principal = PrincipalContext(self.engine.principal, self.engine.token_hash)
        self.body = AnswerRequest(expected_case_revision=2, association_ids=[self.engine.association])
        self.pin = InvestigatorProfilePin(self.engine.case, self.engine.profile, 3,
            Budget(calls=2, input_tokens=100000, output_tokens=1024, tool_bytes=SEARCH_PAGE_BYTES, wall_seconds=5))
        self.store = FakeStore()
        self.transport = ScriptedMock([final_round()])
        self.root = Path.cwd() / "synthetic-unused-root"
        self.resolver = InvestigatorResolver(enabled=True, engine=self.engine, evidence_root=self.root,
            profile_pin=self.pin, store=self.store, transport=self.transport)
        self.addCleanup(lambda: self.assertEqual(self.engine.checkouts, 0))

    def resolve(self, **changes):
        args = dict(principal=self.principal, case_id=self.engine.case, body=self.body, raw_bearer=self.engine.token)
        args.update(changes)
        return self.resolver.resolve_authorized(**args)

    def denied(self, callback, status):
        with self.assertRaises(Problem) as error:
            callback()
        self.assertEqual(error.exception.status, status)
        self.assertNotIn(self.engine.token, str(error.exception))
        self.assertNotIn(self.engine.token, error.exception.message)
        self.assertEqual(self.engine.checkouts, 0)

    def enter(self, **changes):
        with self.resolve(**changes):
            self.fail("Admission unexpectedly succeeded")

    def test_current_admission_rechecks_exact_profile_case_selection_and_closes(self):
        before = deepcopy((self.engine.row, self.engine.enrollment, self.engine.persisted_case, self.engine.selected))
        with self.resolve() as admission:
            self.assertEqual(self.engine.checkouts, 0)
            self.assertTrue(all(conn.closed for conn in self.engine.connections))
            self.assertEqual(admission.context.locations, ())
            self.assertEqual(admission.profile.id, self.pin.profile_id)
            self.assertEqual(admission.budget, self.pin.budget)
            self.assertEqual(admission.selection[0].association_id, self.engine.association)
            self.assertTrue(admission.authorize())
            self.assertTrue(admission.context.authorize_profile(admission.profile))
            admission.case.title = "Consumer view mutation"
            self.assertTrue(admission.authorize())
            self.assertNotIn(self.engine.token, repr(admission))
            escaped = admission
        self.assertFalse(escaped.authorize())
        self.assertFalse(escaped.context.authorize_profile(escaped.profile))
        self.assertTrue(escaped.context.canceled())
        self.assertEqual(before, (self.engine.row, self.engine.enrollment, self.engine.persisted_case, self.engine.selected))
        self.assertGreater(self.engine.commits, 0)
        self.assertTrue(all(sql.startswith("SELECT") for sql, _ in self.engine.calls))
        self.assertTrue(all(result.closed for result in self.engine.results))

    def test_raw_bearer_digest_consistency_precedes_persisted_policy_checks(self):
        for token in (None, "", "wrong synthetic bearer", 4):
            self.denied(lambda: self.enter(raw_bearer=token, case_id=uuid4()), 404)
        self.assertEqual(self.engine.calls, [])
        self.denied(lambda: self.enter(case_id=uuid4()), 404)
        self.assertEqual(self.engine.calls, [])

    def test_default_disabled_and_listing_unavailable_fail_closed(self):
        disabled = InvestigatorResolver()
        with self.assertRaises(Problem) as error:
            with disabled.resolve_authorized(self.principal, self.engine.case, self.body, raw_bearer=self.engine.token):
                self.fail("Disabled resolver admitted")
        self.assertEqual(error.exception.status, 503)
        listing = AnswerRequest.model_validate({**self.body.model_dump(), "include_artifacts": True})
        self.denied(lambda: self.enter(body=listing), 503)
        self.assertEqual(self.engine.calls, [])
        self.assertEqual(self.store.values, [])

    def test_stale_case_profile_grant_disabled_and_incomplete_enrollment(self):
        for mapping, key, value, status in ((self.engine.persisted_case, "revision", 3, 409),
            (self.engine.row, "revision", 4, 409), (self.engine.row, "enabled", False, 403),
            (self.engine.enrollment, "state", "pending", 403),
            (self.engine.enrollment, "principal_id", uuid4(), 403)):
            original = mapping[key]
            mapping[key] = value
            self.denied(self.enter, status)
            mapping[key] = original
        for grant in (False, None):
            self.engine.grant = grant
            self.denied(self.enter, 403)
        self.assertEqual(self.store.values, [])

    def test_complete_committed_exact_selection_and_strict_bounds(self):
        for key, value in (("publication_status", "pending"), ("case_id", uuid4()),
            ("association_id", uuid4()), ("revision", True), ("sha256", "bad"), ("bytes", 0), ("bytes", 131073)):
            original = self.engine.selected[key]
            self.engine.selected[key] = value
            self.denied(self.enter, 404)
            self.engine.selected[key] = original
        self.denied(lambda: self.enter(body=AnswerRequest(expected_case_revision=2, association_ids=[uuid4()])), 404)
        with self.resolve(body=AnswerRequest(expected_case_revision=2, association_ids=[])) as admission:
            self.assertEqual(admission.selection, ())

    def test_fresh_callbacks_deny_case_selection_profile_grant_and_token_changes(self):
        with self.resolve() as admission:
            for mapping, key, value in ((self.engine.persisted_case, "objective", "changed"),
                (self.engine.selected, "revision", 2), (self.engine.selected, "bytes", 5),
                (self.engine.row, "enabled", False), (self.engine.enrollment, "state", "pending")):
                original = mapping[key]
                mapping[key] = value
                self.assertFalse(admission.authorize())
                mapping[key] = original
            self.engine.grant = False
            self.assertFalse(admission.authorize())
            self.engine.grant = True
            self.engine.token_hash = "b" * 64
            self.assertFalse(admission.context.authorize_profile(admission.profile))

    def test_invalidated_connection_before_isolation_and_scoped_reader_lifetime(self):
        self.engine.invalidated = True
        self.denied(self.enter, 404)
        self.assertEqual(self.engine.getters, 0)
        self.assertEqual(self.engine.calls, [])
        self.engine.invalidated = False
        self.engine.invalidate_after_case = True
        self.denied(self.enter, 404)
        self.assertFalse(any(sql == SELECTION_SQL for sql, _ in self.engine.calls))
        self.engine.invalidate_after_case = False
        reader_calls = []
        def bind(engine, root, principal, case):
            self.assertEqual((engine, root, principal, case), (self.engine, self.root, self.engine.principal, self.engine.case))
            return lambda *args: reader_calls.append(args) or b"ok"
        with patch("services.api.providers.case_answer_resolver.bind_read_range", side_effect=bind):
            with self.resolve() as admission:
                self.assertEqual(admission.context.read_range(self.engine.association, "hash", 0, 2), b"ok")
                self.assertEqual(admission.context.locations, ())
            self.denied(lambda: admission.context.read_range(self.engine.association, "hash", 0, 2), 404)
        self.assertEqual(len(reader_calls), 1)

    def test_provider_dispatch_has_no_checkouts_with_actual_case_answer(self):
        engine = self.engine
        class Transport(ScriptedMock):
            def complete(self, *args):
                self_test.assertEqual(engine.checkouts, 0)
                self_test.assertTrue(all(conn.closed for conn in engine.connections))
                return super().complete(*args)
        self_test = self
        transport = Transport([final_round()])
        with self.resolve() as admission:
            result = case_answer(admission.context, admission.profile, admission.budget,
                store=admission.store, transport=transport)
            self.assertIsNone(result.error)
            self.assertEqual(result.usage.calls, 1)
        self.assertEqual(self.engine.checkouts, 0)

    def test_actual_search_dispatches_only_after_observations_close(self):
        engine, owner = self.engine, self
        class Transport(ScriptedMock):
            def complete(self, *args):
                owner.assertEqual(engine.checkouts, 0)
                return super().complete(*args)
        with patch("services.api.investigator_search.bind_read_range", return_value=lambda *args: self.engine.raw):
            with self.resolve(body=AnswerRequest.model_validate({**self.body.model_dump(), "include_search": True})) as admission:
                result = case_answer(admission.context, admission.profile, admission.budget, store=self.store,
                    transport=Transport([search_round(), final_round()]), include_search=True, principal=admission.principal,
                    search_engine=admission.search_engine, evidence_root=admission.evidence_root, search_selection=admission.selection)
                self.assertIsNone(result.error)
                self.assertEqual((result.usage.calls, result.usage.tool_bytes), (2, SEARCH_PAGE_BYTES))

    def test_pin_is_explicit_copied_and_budget_cannot_expand_profile_caps(self):
        with self.assertRaises(ValueError):
            InvestigatorResolver(enabled=True)
        original = self.pin.budget.calls
        object.__setattr__(self.pin.budget, "calls", 16)
        with self.resolve() as admission:
            self.assertEqual(admission.budget.calls, original)
        excessive = replace(self.pin, budget=Budget(calls=16, input_tokens=100000, output_tokens=1024,
                                                   tool_bytes=32, wall_seconds=5))
        self.resolver = InvestigatorResolver(enabled=True, engine=self.engine, evidence_root=self.root,
            profile_pin=excessive, store=self.store, transport=self.transport)
        self.denied(self.enter, 422)

    def test_application_sources_are_immutable_detached_backend_identities_only(self):
        sources = self.resolver.application_sources()
        self.assertIs(sources.engine, self.engine)
        self.assertEqual(sources.evidence_root, self.root)
        self.assertIsNot(sources.evidence_root, self.resolver._root)
        self.assertEqual({field.name for field in fields(sources)}, {"engine", "evidence_root"})
        with self.assertRaises(FrozenInstanceError):
            sources.engine = object()
        self.assertNotIn(str(self.root), repr(sources))
        self.assertEqual(self.engine.calls, [])
        self.assertEqual(self.store.values, [])
        self.assertIsNone(InvestigatorResolver().application_sources())

    def test_application_sources_rejects_corrupt_enablement_without_discovery(self):
        self.resolver._enabled = 1
        with self.assertRaises(ValueError):
            self.resolver.application_sources()
        self.assertEqual(self.engine.calls, [])

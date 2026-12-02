"""Real authority/repository/binding logic, fake persisted SQL and DTOs only."""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
import hashlib
import unittest
from unittest.mock import Mock
from uuid import UUID, uuid4

from adapters.models.contracts import Budget
from services.api.errors import Problem
from services.api.profiles import authority
from services.api.profiles.contracts import ENDPOINT, default_caps


class Result:
    def __init__(self, value):
        self.value = value
    def scalar_one_or_none(self):
        return self.value
    def mappings(self):
        return self
    def one_or_none(self):
        return deepcopy(self.value)


class Connection:
    closed = invalidated = False
    def __init__(self, engine):
        self.engine = engine
    def execute(self, statement, params):
        assert self.closed is False and self.invalidated is False
        sql, engine = str(statement), self.engine
        engine.calls.append((sql, dict(params)))
        if sql == "SELECT id FROM principals WHERE token_hash=:h FOR SHARE":
            return Result(engine.principal if params["h"] == engine.token_hash else None)
        if "SELECT g.can_write" in sql:
            allowed = params["p"] == engine.principal and params["c"] == engine.row["case_id"]
            return Result(engine.grant if allowed else None)
        if "pg_advisory_xact_lock" in sql:
            return Result(None)
        if "SELECT * FROM provider_profile_versions" in sql:
            selected = params["p"] == engine.row["profile_id"] and params["c"] == engine.row["case_id"]
            return Result(engine.row if selected else None)
        if "SELECT * FROM provider_enrollments" in sql:
            if engine.invalidate_after_binding:
                self.invalidated = True
            return Result(engine.enrollment if params["o"] == engine.enrollment["operation_id"] else None)
        raise AssertionError("Unexpected SQL")
    def commit(self):
        raise AssertionError("Caller transaction must remain owned")
    rollback = close = commit


class Engine:
    def __init__(self):
        self.principal, self.case, self.profile, self.operation = (uuid4() for _ in range(4))
        self.token = "SYNTHETIC_LOCAL_BEARER_NOT_A_CREDENTIAL"
        self.token_hash = hashlib.sha256(self.token.encode()).hexdigest()
        self.grant, self.invalidate_after_binding = True, False
        self.calls, self.checkouts = [], 0
        self.conn = Connection(self)
        self.row = {"profile_id": self.profile, "case_id": self.case, "revision": 3,
            "endpoint": ENDPOINT, "model": "synthetic-model", "label": "synthetic profile",
            "created_at": datetime(2026, 12, 2, tzinfo=timezone.utc), "enabled": True,
            "credential_ref": "wincred:omniforge:v1:" + str(uuid4()),
            "binding_operation_id": self.operation, "binding_principal_id": self.principal,
            "binding_expected_revision": 1, **default_caps().model_dump()}
        self.enrollment = {"operation_id": self.operation, "principal_id": self.principal,
            "case_id": self.case, "profile_id": self.profile, "expected_revision": 1,
            "credential_ref": self.row["credential_ref"], "attached_revision": 2, "state": "attached"}
    @contextmanager
    def begin(self):
        self.checkouts += 1
        try:
            yield self.conn
        finally:
            self.checkouts -= 1
    def connect(self):
        raise AssertionError("No acquisition outside supplied transaction")
    def dispose(self):
        raise AssertionError("Caller owns engine")


class InvestigatorProfileAuthority(unittest.TestCase):
    def setUp(self):
        self.engine = Engine()
        self.addCleanup(lambda: self.assertEqual(self.engine.checkouts, 0))
    def load(self, **changes):
        args = dict(principal_id=self.engine.principal, case_id=self.engine.case,
            profile_id=self.engine.profile, expected_revision=3,
            purpose=authority.Purpose.EXECUTE_INVESTIGATOR, bearer_token=self.engine.token)
        args.update(changes)
        return authority.load_profile(self.engine, **args)
    def deny(self, callback, code):
        with self.assertRaises(Problem) as caught:
            callback()
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn(self.engine.token, caught.exception.message)
        self.assertNotIn(self.engine.row["credential_ref"], caught.exception.message)
    def authorize(self, pin, **changes):
        args = dict(engine=self.engine, principal_id=self.engine.principal, case_id=self.engine.case,
            pinned_snapshot=pin, purpose=authority.Purpose.EXECUTE_INVESTIGATOR, bearer_token=self.engine.token)
        args.update(changes)
        return authority.bind_authorize_profile(**args)

    def test_current_enabled_own_binding_write_authority_and_narrow_budget(self):
        budget = default_caps().model_copy(update={"output_tokens": 128, "tool_bytes": 16})
        before = deepcopy((self.engine.row, self.engine.enrollment))
        pin = self.load(requested_budget=budget)
        self.assertIs(pin.purpose, authority.Purpose.EXECUTE_INVESTIGATOR)
        self.assertEqual(pin.budget, budget)
        self.assertEqual(pin.profile.endpoint, ENDPOINT)
        self.assertEqual(pin.binding.principal_id, self.engine.principal)
        self.assertEqual(before, (self.engine.row, self.engine.enrollment))
        self.assertTrue(self.authorize(pin)(pin.profile))
        self.assertTrue(all(sql.startswith("SELECT") for sql, _ in self.engine.calls))
        self.assertIn("FOR SHARE", self.engine.calls[0][0])
        self.assertIn("FOR SHARE OF g,p", self.engine.calls[1][0])
        self.assertNotIn(self.engine.token, repr(pin))
        self.assertNotIn(self.engine.row["credential_ref"], repr(pin))

    def test_read_only_missing_foreign_or_revoked_grants_never_authorize_secret_use(self):
        for grant in (False, None):
            self.engine.grant = grant
            self.deny(self.load, "profile_forbidden")
        self.engine.grant = True
        self.deny(lambda: self.load(case_id=uuid4()), "profile_forbidden")
        pin = self.load()
        self.engine.grant = False
        self.assertFalse(self.authorize(pin)(pin.profile))

    def test_explicit_current_token_required_and_rotation_denies_fresh_authorizer(self):
        for token in (None, "", 7):
            before = len(self.engine.calls)
            self.deny(lambda: self.load(bearer_token=token), "profile_purpose_denied")
            self.assertEqual(len(self.engine.calls), before)
        self.deny(lambda: self.load(bearer_token="stale synthetic token"), "local_auth_required")
        pin = self.load()
        self.engine.token_hash = hashlib.sha256(b"rotated synthetic token").hexdigest()
        self.assertFalse(self.authorize(pin)(pin.profile))

    def test_foreign_enrollment_owner_denied_even_with_current_write_grant(self):
        other = uuid4()
        self.engine.row["binding_principal_id"] = self.engine.enrollment["principal_id"] = other
        self.deny(self.load, "profile_binding_denied")
        # Existing diagnostic semantics are retained, not silently tightened.
        diagnostic = self.load(purpose=authority.Purpose.EXECUTE_DIAGNOSTIC)
        self.assertIs(diagnostic.purpose, authority.Purpose.EXECUTE_DIAGNOSTIC)

    def test_stale_disabled_incomplete_or_changed_binding_never_authorizes(self):
        pin = self.load()
        for section, key, value in (("row", "revision", 4), ("row", "enabled", False),
                ("enrollment", "state", "pending"), ("enrollment", "credential_ref", "foreign"),
                ("enrollment", "attached_revision", 3)):
            mapping = getattr(self.engine, section)
            original = mapping[key]
            mapping[key] = value
            self.assertFalse(self.authorize(pin)(pin.profile))
            mapping[key] = original
        self.deny(lambda: self.load(expected_revision=2), "stale_revision")
        self.engine.row["enabled"] = False
        self.deny(self.load, "profile_disabled")

    def test_purpose_pins_are_disjoint_and_unknown_purposes_do_no_sql(self):
        investigator = self.load()
        diagnostic = self.load(purpose=authority.Purpose.EXECUTE_DIAGNOSTIC)
        self.assertFalse(self.authorize(diagnostic)(diagnostic.profile))
        self.assertFalse(self.authorize(investigator, purpose=authority.Purpose.EXECUTE_DIAGNOSTIC)(investigator.profile))
        self.assertTrue(self.authorize(diagnostic, purpose=authority.Purpose.EXECUTE_DIAGNOSTIC)(diagnostic.profile))
        before = len(self.engine.calls)
        self.deny(lambda: self.load(purpose="remote_execution"), "profile_purpose_denied")
        self.assertEqual(len(self.engine.calls), before)
        self.assertFalse(self.authorize(replace(investigator, purpose="execute_investigator"))(investigator.profile))

    def test_budget_dto_and_candidate_metadata_cannot_expand_pinned_authority(self):
        pin = self.load()
        oversized = default_caps().model_copy(update={"calls": 3})
        self.deny(lambda: self.load(requested_budget=oversized), "profile_budget_exceeded")
        self.deny(lambda: self.load(requested_budget={}), "profile_budget_exceeded")
        candidate = replace(pin.profile, model="different-model")
        self.assertFalse(self.authorize(pin)(candidate))
        self.engine.row["label"] = "independently changed persisted metadata"
        self.assertFalse(self.authorize(pin)(pin.profile))

    def test_exact_request_types_and_live_connections_guard_nested_sql(self):
        for changes in ({"expected_revision": True}, {"principal_id": str(self.engine.principal)},
                        {"profile_id": uuid4().int}, {"case_id": UUID(int=0)}):
            self.deny(lambda: self.load(**changes), "profile_purpose_denied")
        self.assertEqual(self.engine.calls, [])
        self.engine.conn.invalidated = True
        self.deny(self.load, "profile_purpose_denied")
        self.assertEqual(self.engine.calls, [])
        self.engine.conn.invalidated = False
        self.engine.invalidate_after_binding = True
        self.deny(self.load, "profile_purpose_denied")

    def test_conn_seam_bounds_each_statement_without_caller_commit_or_reconnect(self):
        guard = Mock()
        pin = authority.load_profile_conn(self.engine.conn, self.engine.principal, self.engine.case,
            self.engine.profile, 3, authority.Purpose.EXECUTE_INVESTIGATOR,
            bearer_token=self.engine.token, before_statement=guard)
        self.assertIs(pin.purpose, authority.Purpose.EXECUTE_INVESTIGATOR)
        self.assertEqual(guard.call_count, len(self.engine.calls))
        self.engine.calls.clear()
        def invalidate():
            self.engine.conn.invalidated = True
        self.deny(lambda: authority.load_profile_conn(self.engine.conn, self.engine.principal, self.engine.case,
            self.engine.profile, 3, authority.Purpose.EXECUTE_INVESTIGATOR,
            bearer_token=self.engine.token, before_statement=invalidate), "profile_purpose_denied")
        self.assertEqual(self.engine.calls, [])


if __name__ == "__main__":
    unittest.main()

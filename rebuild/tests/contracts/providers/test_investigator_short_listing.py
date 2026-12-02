"""Real listing/composition and scripted model, fake owned pool/metadata only."""
from dataclasses import replace
from pathlib import Path
import unittest
from uuid import UUID, uuid4

from adapters.models.mock import ScriptedMock
from services.api.investigator_artifacts import AUTHORITY_SQL, PAGE_SQL, bind_artifact_list_engine, _cursor
from services.api.providers.artifact_list import ArtifactListError
from services.api.providers.case_investigator import case_answer
from tests.contracts.providers.test_case_investigator import CaseInvestigatorTests, listing_round, final_round


class Result:
    def __init__(self, owner, scalar=None, records=()):
        self.owner, self.scalar, self.records, self.closes = owner, scalar, records, 0
        owner.results.append(self)
    def scalar_one_or_none(self):
        return self.scalar
    def mappings(self):
        return self
    def fetchmany(self, bound):
        self.owner.bounds.append(bound)
        return self.records[:bound]
    def close(self):
        self.closes += 1
        if self.owner.fail_result_close:
            raise RuntimeError("PRIVATE_POOL_RESULT")


class Pool:
    def __init__(self, principal, case, row):
        self.principal, self.case, self.token = principal.principal_id, case, principal.token_digest
        self.rows = [row]
        self.checkouts = self.opened = self.getters = 0
        self.results, self.operations, self.bounds = [], [], []
        self.allowed, self.isolation = True, "READ COMMITTED"
        self.invalidated = self.invalidate_getter = self.wrong_engine = False
        self.fail_result_close = self.fail_connection_close = self.fail_page = False
        self.on_page = lambda: None
    def connect(self):
        owner = self
        class Connection:
            closed = False
            invalidated = owner.invalidated
            engine = object() if owner.wrong_engine else owner
            def __enter__(self):
                assert owner.checkouts == 0
                owner.checkouts += 1
                owner.opened += 1
                return self
            def __exit__(self, *args):
                self.closed = True
                owner.checkouts -= 1
                if owner.fail_connection_close:
                    raise RuntimeError("PRIVATE_POOL_CLOSE")
            def get_isolation_level(self):
                owner.getters += 1
                if owner.invalidate_getter:
                    self.invalidated = True
                return owner.isolation
            def execute(self, statement, parameters):
                assert owner.checkouts == 1 and not self.closed and not self.invalidated
                sql = str(statement)
                owner.operations.append((sql, dict(parameters)))
                if sql == AUTHORITY_SQL:
                    allowed = owner.allowed and parameters == {"principal": owner.principal, "token": owner.token, "case": owner.case}
                    return Result(owner, scalar=owner.principal if allowed else None)
                assert sql == PAGE_SQL
                if owner.fail_page:
                    raise RuntimeError("PRIVATE_PAGE_DRIVER")
                after = parameters["after"]
                anchor = after is None or any(row.id == after for row in owner.rows)
                rows = [row for row in owner.rows if after is None or row.id > after][:parameters["take"]] if anchor else []
                records = [{"cursor_anchor_valid": anchor, **row.model_dump()} for row in rows]
                if not records:
                    records = [{"cursor_anchor_valid": anchor, "id": None}]
                owner.on_page()
                return Result(owner, records=records)
            def commit(self):
                raise AssertionError("No commit")
        return Connection()
    def dispose(self):
        raise AssertionError("Caller owns engine")


class ShortListingTests(unittest.TestCase):
    def setUp(self):
        # Existing inert fixture builder only; no inherited test/runtime execution.
        self.base = CaseInvestigatorTests()
        self.base.setUp()
        self.pool = Pool(self.base.principal, self.base.case, self.base.row)
        self.scope = bind_artifact_list_engine(self.pool, self.base.principal, self.base.case)
        self.addCleanup(self.settled)
    def settled(self):
        self.assertEqual(self.pool.checkouts, 0)
        self.assertTrue(all(result.closes == 1 for result in self.pool.results))
    def deny(self, call, code):
        with self.assertRaises(ArtifactListError) as caught:
            call()
        self.assertEqual(caught.exception.code, code)
        self.assertIsNone(caught.exception.__context__)
        self.assertNotIn("PRIVATE", str(caught.exception))
    def run_case(self, **kwargs):
        owner, test = self.pool, self
        class Transport(ScriptedMock):
            def complete(self, *args, **changes):
                test.assertEqual(owner.checkouts, 0)
                return super().complete(*args, **changes)
        transport = Transport([listing_round(), final_round()])
        store = self.base.store
        original_get = store.get
        def get(ref):
            self.assertEqual(owner.checkouts, 0)
            return original_get(ref)
        store.get = get
        result = case_answer(kwargs.pop("context", self.base.context), self.base.profile, self.base.budget,
            store=store, transport=transport, include_artifacts=True,
            principal=self.base.principal, listing_engine=self.pool, **kwargs)
        return result, transport

    def test_short_authorization_and_page_release_before_result_and_dispatch(self):
        self.assertTrue(self.scope.authorize())
        self.assertEqual(self.pool.checkouts, 0)
        page = self.scope.execute({"limit": 1})
        self.assertEqual(page.items[0].id, self.base.row.id)
        self.assertEqual(self.pool.checkouts, 0)
        result, transport = self.run_case()
        self.assertIsNone(result.error)
        self.assertEqual(transport.calls, 2)
        self.assertGreater(self.pool.opened, 2)
        self.assertTrue(all(sql in (AUTHORITY_SQL, PAGE_SQL) for sql, _ in self.pool.operations))

    def test_rotated_revoked_or_expired_scope_never_dispatches_or_fakes_empty(self):
        self.pool.token = "b" * 64
        self.assertFalse(self.scope.authorize())
        self.deny(lambda: self.scope.execute({}), "forbidden")
        result, transport = self.run_case()
        self.assertIsNotNone(result.error)
        self.assertEqual(transport.calls, 0)
        self.pool.token = self.base.principal.token_digest
        self.pool.allowed = False
        self.deny(lambda: self.scope.execute({}), "forbidden")
        self.pool.allowed = True
        context = replace(self.base.context, authorize_profile=lambda candidate: False)
        result, transport = self.run_case(context=context)
        self.assertIsNotNone(result.error)
        self.assertEqual(transport.calls, 0)

    def test_revocation_during_page_is_forbidden_after_cleanup(self):
        self.pool.on_page = lambda: setattr(self.pool, "allowed", False)
        self.deny(lambda: self.scope.execute({}), "forbidden")
        self.assertEqual(self.pool.checkouts, 0)

    def test_live_provenance_and_isolation_refuse_without_sql(self):
        for name, value in (("wrong_engine", True), ("invalidated", True),
                            ("invalidate_getter", True), ("isolation", "SERIALIZABLE")):
            before = len(self.pool.operations)
            original = getattr(self.pool, name)
            setattr(self.pool, name, value)
            self.assertFalse(self.scope.authorize())
            self.deny(lambda: self.scope.execute({}), "forbidden")
            self.assertEqual(len(self.pool.operations), before)
            setattr(self.pool, name, original)

    def test_cursor_scope_valid_paging_and_missing_anchor_keep_existing_policy(self):
        self.pool.rows = [self.base.row.model_copy(update={"id": UUID(int=i)}) for i in (1, 2)]
        first = self.scope.execute({"limit": 1})
        second = self.scope.execute({"limit": 1, "cursor": first.next_cursor})
        self.assertEqual([first.items[0].id, second.items[0].id], [UUID(int=1), UUID(int=2)])
        self.assertIsNone(second.next_cursor)
        foreign = _cursor(uuid4(), self.base.case, UUID(int=1))
        self.deny(lambda: self.scope.execute({"cursor": foreign}), "reader_failed")
        self.pool.rows = self.pool.rows[1:]
        self.deny(lambda: self.scope.execute({"cursor": first.next_cursor}), "reader_failed")
        self.deny(lambda: self.scope.execute({"limit": True}), "invalid_arguments")

    def test_cleanup_and_driver_errors_are_fixed_and_return_no_page(self):
        for flag in ("fail_page", "fail_result_close", "fail_connection_close"):
            setattr(self.pool, flag, True)
            self.deny(lambda: self.scope.execute({}), "reader_failed")
            self.assertFalse(self.scope.authorize()) if flag != "fail_page" else None
            setattr(self.pool, flag, False)
            self.assertEqual(self.pool.checkouts, 0)

    def test_borrowed_compatibility_and_ambiguous_or_cross_engine_refusal(self):
        result = case_answer(self.base.context, self.base.profile, self.base.budget, store=self.base.store,
            transport=ScriptedMock([listing_round(), final_round()]), include_artifacts=True,
            principal=self.base.principal, connection=self.base.connection)
        self.assertIsNone(result.error)
        self.assertFalse(self.base.connection.closed)
        result, transport = self.run_case(connection=self.base.connection)
        self.assertEqual((result.error, transport.calls), ("forbidden", 0))
        result, transport = self.run_case(include_search=True, search_engine=object(), search_selection=(),
                                           evidence_root=Path(Path(__file__).anchor) / "synthetic-unused")
        self.assertEqual((result.error, transport.calls), ("forbidden", 0))

    def test_combined_same_engine_search_and_listing_release_before_dispatch(self):
        result, transport = self.run_case(include_search=True, search_engine=self.pool, search_selection=(),
                                           evidence_root=Path(Path(__file__).anchor) / "synthetic-unused")
        self.assertIsNone(result.error)
        self.assertEqual(transport.calls, 2)


if __name__ == "__main__":
    unittest.main()

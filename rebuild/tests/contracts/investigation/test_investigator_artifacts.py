"""Injected core connection only; no engine, SQL server, file or network I/O."""
import base64
from datetime import datetime, timezone
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from services.api.contracts import ArtifactAssociation
from services.api.investigator_artifacts import AUTHORITY_SQL, PAGE_SQL, bind_artifact_list
from services.api.providers.artifact_list import ArtifactListError
from services.api.streams import PrincipalContext
from services.api import evidence


class Result:
    def __init__(self, *, scalar=None, records=None):
        self.scalar = scalar
        self.records = records
        self.read_bound = None

    def scalar_one_or_none(self):
        return self.scalar

    def mappings(self):
        return self

    def fetchmany(self, count):
        self.read_bound = count
        return self.records[:count]


class Connection:
    def __init__(self, principal, case, pages):
        self.principal, self.case, self.pages = principal, case, list(pages)
        self.decisions = []
        self.isolation = "READ COMMITTED"
        self.calls, self.page_calls, self.results = [], [], []
        self.reader_error = False
        self.closed, self.invalidated = False, False
        self.isolation_calls = 0
        self.after_isolation = None
        self.after_execute = None

    def get_isolation_level(self):
        self.isolation_calls += 1
        if self.after_isolation is not None:
            self.after_isolation(self)
        return self.isolation

    def returned(self, result):
        if self.after_execute is not None:
            self.after_execute(self)
        return result

    def execute(self, statement, parameters):
        query = str(statement)
        self.calls.append((query, dict(parameters)))
        if query == AUTHORITY_SQL:
            allowed = self.decisions.pop(0) if self.decisions else True
            allowed = allowed and parameters == {"principal": self.principal.principal_id,
                "token": self.principal.token_digest, "case": self.case}
            return self.returned(Result(scalar=self.principal.principal_id if allowed else None))
        if query == PAGE_SQL:
            self.page_calls.append(dict(parameters))
            if self.reader_error:
                raise RuntimeError("SENSITIVE_DRIVER_ERROR")
            result = Result(records=self.pages.pop(0))
            self.results.append(result)
            return self.returned(result)
        raise AssertionError("Unexpected SQL")

    def commit(self):
        raise AssertionError("Caller transaction must not be committed")

    def close(self):
        raise AssertionError("Caller connection must not be closed")


class InvestigatorArtifacts(unittest.TestCase):
    def setUp(self):
        self.case = uuid4()
        self.principal = PrincipalContext(uuid4(), "a" * 64)
        self.rows = [ArtifactAssociation(id=UUID(int=index), case_id=self.case, artifact_id=uuid4(),
            source_id=uuid4(), sha256="c" * 64, bytes=12, media_type="text/plain", original_name="SENSITIVE_NAME",
            imported_at=datetime(2026, 1, 1, tzinfo=timezone.utc), publication_status="committed",
            warnings=["SENSITIVE_WARNING"], revision=1) for index in (1, 2, 3)]

    def records(self, rows):
        return [{"cursor_anchor_valid": True, **row.model_dump()} for row in rows]

    def refused(self, call, args, code):
        with self.assertRaises(ArtifactListError) as error:
            call(args)
        self.assertEqual(error.exception.code, code)
        self.assertNotIn("SENSITIVE", str(error.exception))

    def wire(self, *, principal=None, case=None, anchor=None, version=1):
        return base64.urlsafe_b64encode(bytes([version]) + (principal or self.principal.principal_id).bytes +
            (case or self.case).bytes + (anchor or self.rows[0].id).bytes).decode()

    def test_projection_canonical_cursor_and_bounded_query(self):
        conn = Connection(self.principal, self.case, [self.records(self.rows)])
        page = bind_artifact_list(conn, self.principal, self.case)({"limit": 2})
        self.assertEqual([row.id for row in page.items], [UUID(int=1), UUID(int=2)])
        self.assertEqual(page.next_cursor, self.wire(anchor=UUID(int=2)))
        self.assertEqual(len(page.next_cursor), 68)
        self.assertNotIn("SENSITIVE", page.model_dump_json())
        self.assertEqual(set(page.items[0].model_dump()), {"id", "artifact_id", "source_id", "sha256", "bytes", "media_type", "revision"})
        self.assertEqual(conn.page_calls, [{"case": self.case, "after": None, "take": 3}])
        self.assertEqual(conn.results[0].read_bound, 4)
        self.assertIn(evidence.ASSOCIATION_SQL, PAGE_SQL)
        self.assertIn("x.publication_status='committed'", PAGE_SQL)
        self.assertIn("a.publication_status='committed'", PAGE_SQL)
        self.assertIn("ORDER BY a.id LIMIT :take", PAGE_SQL)
        self.assertTrue(PAGE_SQL.endswith(") page ON TRUE ORDER BY page.id"))

    def test_bound_callable_reuses_fixed_scope_with_exact_keyset_anchor(self):
        conn = Connection(self.principal, self.case, [self.records(self.rows[:2]), self.records(self.rows[1:2])])
        call = bind_artifact_list(conn, self.principal, self.case)
        first = call({"limit": 1})
        second = call({"limit": 1, "cursor": first.next_cursor})
        self.assertEqual(conn.page_calls[1], {"case": self.case, "after": UUID(int=1), "take": 2})
        self.assertEqual(second.items[0].id, UUID(int=2))
        self.assertIsNone(second.next_cursor)

    def test_scope_and_noncanonical_cursors_refuse_before_page_sql(self):
        canonical = self.wire()
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        bad_padding_bits = canonical[:-3] + alphabet[(alphabet.index(canonical[-3]) + 1) % 64] + "=="
        for cursor in (self.wire(principal=uuid4()), self.wire(case=uuid4()), self.wire(version=2),
                       canonical.rstrip("="), bad_padding_bits, "YQ=="):
            conn = Connection(self.principal, self.case, [])
            self.refused(bind_artifact_list(conn, self.principal, self.case), {"cursor": cursor}, "reader_failed")
            self.assertEqual(conn.page_calls, [])

    def test_missing_or_unpublished_anchor_refuses_in_same_page_statement(self):
        conn = Connection(self.principal, self.case, [[{"cursor_anchor_valid": False, "id": None}]])
        self.refused(bind_artifact_list(conn, self.principal, self.case), {"cursor": self.wire()}, "reader_failed")
        self.assertEqual(len(conn.page_calls), 1)

    def test_authority_before_read_after_read_and_before_return(self):
        for decisions in ([False], [True, False], [True, True, False], [True, True, True, False]):
            conn = Connection(self.principal, self.case, [self.records(self.rows[:1])])
            conn.decisions = list(decisions)
            self.refused(bind_artifact_list(conn, self.principal, self.case), {}, "forbidden")
            self.assertEqual(len(conn.page_calls), int(len(decisions) > 2))

    def test_foreign_and_unpublished_driver_rows_refuse_projection(self):
        for changed in ({"case_id": uuid4()}, {"publication_status": "pending"}, {"publication_status": "failed"}):
            conn = Connection(self.principal, self.case, [self.records([self.rows[0].model_copy(update=changed)])])
            self.refused(bind_artifact_list(conn, self.principal, self.case), {}, "invalid_page")

    def test_order_duplicates_and_excess_rows_refuse_whole_page(self):
        for rows in ([self.rows[1], self.rows[0]], [self.rows[0], self.rows[0]], self.rows):
            conn = Connection(self.principal, self.case, [self.records(rows)])
            self.refused(bind_artifact_list(conn, self.principal, self.case), {"limit": 1}, "reader_failed")

    def test_invalid_arguments_and_scope_overrides_run_no_sql(self):
        for args in ({"case_id": str(self.case)}, {"principal_id": str(self.principal.principal_id)}, {"token": "SENSITIVE"},
                     {"limit": True}, {"limit": 101}, {"cursor": "x" * 101}):
            conn = Connection(self.principal, self.case, [])
            self.refused(bind_artifact_list(conn, self.principal, self.case), args, "invalid_arguments")
            self.assertEqual(conn.calls, [])

    def test_unsupported_isolation_and_reader_failures_are_fixed(self):
        conn = Connection(self.principal, self.case, [])
        conn.isolation = "REPEATABLE READ"
        self.refused(bind_artifact_list(conn, self.principal, self.case), {}, "forbidden")
        self.assertEqual(conn.calls, [])
        conn.isolation, conn.reader_error = "READ COMMITTED", True
        self.refused(bind_artifact_list(conn, self.principal, self.case), {}, "reader_failed")

    def test_empty_terminal_page_and_context_scalar_snapshot(self):
        conn = Connection(self.principal, self.case, [[{"cursor_anchor_valid": True, "id": None}]])
        call = bind_artifact_list(conn, self.principal, self.case)
        old = self.principal
        conn.principal = PrincipalContext(old.principal_id, old.token_digest)
        object.__setattr__(old, "token_digest", "b" * 64)
        page = call({})
        self.assertEqual(page.items, ())
        self.assertIsNone(page.next_cursor)
        self.assertEqual(conn.calls[0][1]["token"], "a" * 64)

    def test_invalid_server_scope_refuses_without_connection_access(self):
        bad = object.__new__(UUID)
        object.__setattr__(bad, "int", True)
        for principal, case in ((None, self.case), (self.principal, "request-case"), (self.principal, bad)):
            conn = Connection(self.principal, self.case, [])
            with self.assertRaises(ArtifactListError) as error:
                bind_artifact_list(conn, principal, case)
            self.assertEqual(error.exception.code, "forbidden")
            self.assertEqual(conn.calls, [])

    def test_dead_or_nonboolean_connection_state_denies_before_isolation(self):
        for closed, invalidated in ((True, False), (False, True), (None, False), (False, None),
                                    (0, False), (False, 0)):
            conn = Connection(self.principal, self.case, [])
            conn.closed, conn.invalidated = closed, invalidated
            with self.subTest(closed=closed, invalidated=invalidated):
                self.refused(bind_artifact_list(conn, self.principal, self.case), {}, "forbidden")
                self.assertEqual(conn.isolation_calls, 0)
                self.assertEqual(conn.calls, [])
        conn = Connection(self.principal, self.case, [])
        del conn.invalidated
        self.refused(bind_artifact_list(conn, self.principal, self.case), {}, "forbidden")
        self.assertEqual(conn.isolation_calls, 0)
        self.assertEqual(conn.calls, [])

    def test_invalidation_during_isolation_denies_before_authority_sql(self):
        conn = Connection(self.principal, self.case, [])
        conn.after_isolation = lambda current: setattr(current, "invalidated", True)
        self.refused(bind_artifact_list(conn, self.principal, self.case), {}, "forbidden")
        self.assertEqual(conn.isolation_calls, 1)
        self.assertEqual(conn.calls, [])

    def test_dead_connection_between_sql_stages_never_reacquires(self):
        for attribute in ("invalidated", "closed"):
            for stage in (1, 2, 3):
                conn = Connection(self.principal, self.case, [self.records(self.rows[:1])])
                def invalidate(current):
                    if len(current.calls) == stage:
                        setattr(current, attribute, True)
                conn.after_execute = invalidate
                with self.subTest(attribute=attribute, stage=stage):
                    self.refused(bind_artifact_list(conn, self.principal, self.case), {}, "forbidden")
                    self.assertEqual(len(conn.calls), stage)
                    self.assertEqual(len(conn.page_calls), int(stage == 3))
                    self.assertEqual(conn.isolation_calls, 1)

    def test_invalidation_after_cursor_validation_denies_before_page_sql(self):
        conn = Connection(self.principal, self.case, [])
        def invalidate(*args):
            conn.invalidated = True
            return None
        with patch("services.api.investigator_artifacts._anchor", side_effect=invalidate):
            self.refused(bind_artifact_list(conn, self.principal, self.case), {}, "forbidden")
        self.assertEqual(len(conn.calls), 2)
        self.assertEqual(conn.page_calls, [])
        self.assertEqual(conn.isolation_calls, 1)


if __name__ == "__main__":
    unittest.main(failfast=True)

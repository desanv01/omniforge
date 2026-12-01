"""Synthetic authoritative rows and verified-reader seam; no DB or file I/O."""
import hashlib
from pathlib import Path
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from packages.contracts.investigation.exact_search import search
from services.api.investigator_search import (
    SELECTION_SQL, InvestigatorSearchError, bind_exact_evidence_search,
)
from services.api.streams import PrincipalContext


class Result:
    def __init__(self, engine, rows):
        self.engine, self.rows = engine, rows

    def mappings(self):
        return self

    def fetchmany(self, count):
        self.engine.fetch_counts.append(count)
        return self.rows[:count]

    def close(self):
        self.engine.result_closes += 1


class Connection:
    def __init__(self, engine):
        self.engine = engine
        self.closed, self.invalidated = engine.closed, engine.invalidated

    def __enter__(self):
        self.engine.checkouts += 1
        return self

    def __exit__(self, *args):
        self.engine.checkouts -= 1
        self.engine.closes += 1

    def get_isolation_level(self):
        self.engine.isolation_calls += 1
        if self.engine.invalidate_on_isolation:
            self.invalidated = True
        return self.engine.isolation

    def execute(self, statement, parameters):
        assert str(statement) == SELECTION_SQL
        self.engine.calls.append(dict(parameters))
        if self.engine.failure:
            raise RuntimeError("PRIVATE_DB_SENTINEL")
        if not self.engine.authorized or parameters["token"] != self.engine.context.token_digest:
            rows = []
        elif self.engine.override is not None:
            rows = self.engine.override
        else:
            rows = [dict(self.engine.rows[key]) for key in parameters["selected"]
                    if key in self.engine.rows and self.engine.rows[key]["case_id"] == parameters["case"]
                    and self.engine.rows[key]["publication_status"] == "committed"]
            if not rows:
                rows = [{"case_id": parameters["case"], "association_id": None,
                         "revision": None, "publication_status": None, "sha256": None, "bytes": None}]
        return Result(self.engine, rows)


class Engine:
    def __init__(self, context, rows):
        self.context, self.rows = context, rows
        self.calls, self.fetch_counts = [], []
        self.checkouts = self.closes = self.result_closes = self.isolation_calls = 0
        self.closed = self.invalidated = self.invalidate_on_isolation = False
        self.authorized = True
        self.failure = False
        self.override = None
        self.isolation = "READ COMMITTED"

    def connect(self):
        return Connection(self)

    def dispose(self):
        raise AssertionError("Caller owns engine lifetime")


class AuthorizedExactSearch(unittest.TestCase):
    def setUp(self):
        self.case = uuid4()
        self.context = PrincipalContext(uuid4(), "a" * 64)
        self.identifiers = (UUID(int=1), UUID(int=2))
        self.data = {self.identifiers[0]: "αxαx".encode(), self.identifiers[1]: b"public text"}
        rows = {key: {"case_id": self.case, "association_id": key, "revision": 1,
                     "publication_status": "committed", "sha256": hashlib.sha256(value).hexdigest(),
                     "bytes": len(value)} for key, value in self.data.items()}
        self.engine = Engine(self.context, rows)
        self.reads = []
        self.after_read = None
        self.root = Path(Path(__file__).anchor) / "synthetic-artifacts"
        self.bind = self.enterContext(patch("services.api.investigator_search.bind_read_range", return_value=self.read))
        self.addCleanup(self.settled)

    def settled(self):
        self.assertEqual(self.engine.checkouts, 0)
        self.assertEqual(self.engine.result_closes, len(self.engine.calls) - int(bool(self.engine.failure)))

    def read(self, identifier, digest, start, end):
        self.reads.append((identifier, digest, start, end))
        value = self.data[identifier]
        if self.after_read:
            self.after_read(identifier)
        return value

    def call(self, selected=None):
        return bind_exact_evidence_search(self.engine, self.root, self.context, self.case,
                                          self.identifiers if selected is None else selected)

    def denied(self, callback, code):
        with self.assertRaises(InvestigatorSearchError) as caught:
            callback()
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn("PRIVATE", str(caught.exception))

    def test_fresh_verified_full_bytes_exact_multibyte_ranges_and_redaction(self):
        page = self.call()("α", limit=1)
        self.assertEqual([(x.start, x.end) for x in page.matches], [(0, 2)])
        self.assertEqual(page.total_matches, 2)
        self.assertTrue(page.has_more)
        self.assertEqual(page.coverage, "supplied_snapshot_only")
        self.assertNotIn("public text", page.canonical_json())
        self.assertNotIn("original_bytes", page.canonical_json())
        self.assertEqual(len(self.reads), 2)
        self.assertTrue(all(start == 0 and end == len(self.data[key]) for key, digest, start, end in self.reads))
        self.bind.assert_called_once_with(self.engine, self.root, self.context.principal_id, self.case)
        self.assertEqual(len(self.engine.calls), 3)
        self.assertTrue(all(args["principal"] == self.context.principal_id and args["case"] == self.case
                            and args["token"] == self.context.token_digest for args in self.engine.calls))

    def test_selection_and_snapshot_cursor_reuse(self):
        first = self.call()("α", limit=1)
        second = self.call(tuple(reversed(self.identifiers)))("α", limit=1, cursor=first.next_cursor)
        self.assertEqual([(x.start, x.end) for x in second.matches], [(3, 5)])
        self.assertFalse(second.has_more)
        self.assertEqual(first.snapshot_identity, second.snapshot_identity)
        self.denied(lambda: self.call((self.identifiers[0],))("α", cursor=first.next_cursor), "stale_cursor")
        self.denied(lambda: self.call()("x", cursor=first.next_cursor), "stale_cursor")
        self.engine.rows[self.identifiers[0]]["revision"] = 2
        self.denied(lambda: self.call()("α", cursor=first.next_cursor), "stale_cursor")

    def test_zero_selection_authorized_empty_without_byte_reads(self):
        page = self.call(())("anything")
        self.assertEqual(page.matches, ())
        self.assertEqual(page.total_matches, 0)
        self.assertFalse(page.has_more)
        self.assertEqual(self.reads, [])
        self.assertEqual(len(self.engine.calls), 2)
        self.engine.authorized = False
        self.denied(lambda: self.call(())("anything"), "forbidden")

    def test_complete_selection_missing_foreign_or_unpublished_denies_before_bytes(self):
        for change in ("missing", "foreign", "pending"):
            original = dict(self.engine.rows[self.identifiers[1]])
            if change == "missing":
                del self.engine.rows[self.identifiers[1]]
            else:
                self.engine.rows[self.identifiers[1]]["case_id" if change == "foreign" else "publication_status"] = (
                    uuid4() if change == "foreign" else "pending")
            self.denied(lambda: self.call()("α"), "selection_unavailable")
            self.assertEqual(self.reads, [])
            self.engine.rows[self.identifiers[1]] = original

    def test_nonempty_individual_and_aggregate_caps_admitted_before_bytes(self):
        for size in (0, 128 * 1024 + 1, True):
            self.engine.rows[self.identifiers[0]]["bytes"] = size
            self.denied(lambda: self.call()("α"), "selection_unavailable")
        keys = tuple(UUID(int=index) for index in range(1, 10))
        self.engine.rows = {key: {"case_id": self.case, "association_id": key, "revision": 1,
            "publication_status": "committed", "sha256": "c" * 64, "bytes": 128 * 1024} for key in keys}
        self.denied(lambda: self.call(keys)("α"), "selection_unavailable")
        self.assertEqual(self.reads, [])

    def test_token_grant_and_dead_connection_refuse_before_byte_access(self):
        for attribute, value in (("authorized", False), ("closed", True), ("invalidated", True),
                                 ("closed", 0), ("invalidate_on_isolation", True)):
            setattr(self.engine, attribute, value)
            before = len(self.engine.calls)
            self.denied(lambda: self.call()("α"), "forbidden")
            if attribute != "authorized":
                self.assertEqual(len(self.engine.calls), before)
            setattr(self.engine, attribute, False if attribute != "authorized" else True)
        self.engine.context = PrincipalContext(self.context.principal_id, "b" * 64)
        self.denied(lambda: self.call()("α"), "forbidden")
        self.assertEqual(self.reads, [])

    def test_revoked_authority_after_verified_bytes_discards_result(self):
        for selected in ((self.identifiers[0],), self.identifiers):
            self.engine.authorized = True
            self.after_read = lambda key: setattr(self.engine, "authorized", False)
            self.denied(lambda: self.call(selected)("α"), "forbidden")

    def test_revision_or_content_changed_after_read_discards_result(self):
        def revise(key):
            self.engine.rows[key]["revision"] += 1
        self.after_read = revise
        self.denied(lambda: self.call()("α"), "stale_selection")
        self.after_read = lambda key: self.engine.rows[key].update(sha256="c" * 64)
        self.denied(lambda: self.call((self.identifiers[0],))("α"), "stale_selection")

    def test_reader_hash_size_utf8_or_private_failure_discloses_nothing(self):
        original = self.data[self.identifiers[0]]
        for bad in (b"changed", b"\xff", b"\x00"):
            self.data[self.identifiers[0]] = bad
            if bad != b"changed":
                self.engine.rows[self.identifiers[0]].update(sha256=hashlib.sha256(bad).hexdigest(), bytes=len(bad))
            self.denied(lambda: self.call((self.identifiers[0],))("α"), "reader_failed")
        self.data[self.identifiers[0]] = original
        self.after_read = lambda key: (_ for _ in ()).throw(RuntimeError("PRIVATE_BYTES_SENTINEL"))
        self.denied(lambda: self.call((self.identifiers[0],))("α"), "reader_failed")

    def test_match_overflow_never_returns_partial_success(self):
        value = b"x" * 1001
        self.data[self.identifiers[0]] = value
        self.engine.rows[self.identifiers[0]].update(sha256=hashlib.sha256(value).hexdigest(), bytes=len(value))
        self.denied(lambda: self.call((self.identifiers[0],))("x"), "match_limit")
        self.assertEqual(len(self.engine.calls), 2, "Authorized error must pass final observation")

    def test_last_read_revoke_rotate_or_revision_hides_match_overflow(self):
        value = b"x" * 1001
        key = self.identifiers[0]
        self.data[key] = value
        self.engine.rows[key].update(sha256=hashlib.sha256(value).hexdigest(), bytes=len(value))
        for action, expected in (("revoke", "forbidden"), ("rotate", "forbidden"), ("revise", "stale_selection")):
            self.engine.authorized, self.engine.context = True, self.context
            def mutate(identifier):
                if action == "revoke":
                    self.engine.authorized = False
                elif action == "rotate":
                    self.engine.context = PrincipalContext(self.context.principal_id, "b" * 64)
                else:
                    self.engine.rows[identifier]["revision"] += 1
            self.after_read = mutate
            before_queries, before_reads = len(self.engine.calls), len(self.reads)
            with self.subTest(action=action), patch("services.api.investigator_search.search", wraps=search) as projection:
                self.denied(lambda: self.call((key,))("x"), expected)
                projection.assert_called_once()  # Real search reaches its match_limit outcome.
            self.assertEqual(len(self.engine.calls) - before_queries, 2)
            self.assertEqual(len(self.reads) - before_reads, 1)

    def test_last_read_revocation_hides_stale_cursor_outcome(self):
        cursor = self.call()("α", limit=1).next_cursor
        def revoke_on_last(identifier):
            if identifier == self.identifiers[-1]:
                self.engine.authorized = False
        self.after_read = revoke_on_last
        before = len(self.engine.calls)
        with patch("services.api.investigator_search.search", wraps=search) as projection:
            self.denied(lambda: self.call()("x", cursor=cursor), "forbidden")
            projection.assert_called_once()
        self.assertEqual(len(self.engine.calls) - before, 3)

    def test_reader_or_validation_error_also_requires_final_authority(self):
        key = self.identifiers[0]
        for failure in ("bytes", "exception"):
            self.engine.authorized = True
            def revoke(identifier):
                self.engine.authorized = False
                if failure == "exception":
                    raise RuntimeError("PRIVATE_LAST_READ_SENTINEL")
            self.after_read = revoke
            if failure == "bytes":
                self.data[key] = b"wrong size and digest"
            before = len(self.engine.calls)
            with self.subTest(failure=failure):
                self.denied(lambda: self.call((key,))("α"), "forbidden")
            self.assertEqual(len(self.engine.calls) - before, 2)

    def test_invalid_scope_selection_and_arguments_run_no_query_or_read(self):
        for selected in ([self.identifiers[0]], (self.identifiers[0],) * 2,
                         tuple(UUID(int=index) for index in range(1, 34)), (UUID(int=0),)):
            self.denied(lambda: self.call(selected), "invalid_context")
        read = self.call()
        for query, limit in (("", 25), ("x" * 257, 25), ("x", True), ("x", 101)):
            self.denied(lambda: read(query, limit=limit), "invalid_arguments")
        self.assertEqual(self.engine.calls, [])
        self.assertEqual(self.reads, [])

    def test_sql_is_explicit_bounded_parameterized_and_driver_errors_fixed(self):
        self.assertIn("p.token_hash=:token", SELECTION_SQL)
        self.assertIn("g.case_id=c.id", SELECTION_SQL)
        self.assertIn("id=ANY(CAST(:selected AS uuid[]))", SELECTION_SQL)
        self.assertIn("publication_status='committed'", SELECTION_SQL)
        self.assertIn("LIMIT :take", SELECTION_SQL)
        self.assertNotIn("original_name", SELECTION_SQL)
        self.engine.failure = True
        self.denied(lambda: self.call()("α"), "forbidden")
        self.assertEqual(self.reads, [])


if __name__ == "__main__":
    unittest.main(failfast=True)

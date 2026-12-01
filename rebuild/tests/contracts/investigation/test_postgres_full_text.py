"""Fake PostgreSQL port only; no acquisition, real DB or fixture byte reads."""
from dataclasses import FrozenInstanceError
import hashlib
import json
import re
from types import SimpleNamespace
import traceback
import unittest
from uuid import UUID

from packages.contracts.investigation.exact_search import Snapshot, SuppliedEvidence
from infra.investigation import postgres_full_text as candidate

CASE = str(UUID(int=401))
PRIVATE = "PRIVATE_SUPPLIED_EVIDENCE_OR_QUERY"


def item(index, content=b"alpha beta", revision=1):
    return SuppliedEvidence(CASE, str(UUID(int=index)), revision, hashlib.sha256(content).hexdigest(), len(content), content)


def response(parameters, *, nodes=1, hits=True):
    documents = json.loads(parameters["documents"])
    metadata = {"corpus_identity": parameters["corpus_identity"], "query_identity": parameters["query_identity"],
        "encoding": "UTF8", "term_nodes": nodes, "supplied_count": len(documents),
        "matched_count": len(documents) if hits and nodes else 0}
    if hits and nodes and documents:
        return [{**metadata, "document_id": document["document_id"], "score": 500000} for document in documents]
    return [{**metadata, "document_id": None, "score": None}]


class Result:
    def __init__(self, rows):
        self.rows, self.close_calls, self.bounds = rows, 0, []
        self.close_error = self.fetch_error = self.overdeliver = False

    def mappings(self):
        return self

    def fetchmany(self, bound):
        self.bounds.append(bound)
        if self.fetch_error:
            raise RuntimeError(PRIVATE)
        return self.rows if self.overdeliver else self.rows[:bound]

    def close(self):
        self.close_calls += 1
        if self.close_error:
            raise RuntimeError(PRIVATE)


class Connection:
    def __init__(self):
        self.closed = self.invalidated = False
        self.dialect = SimpleNamespace(name="postgresql")
        self.calls = []
        self.factory = response
        self.sql_error = False
        self.after_execute = None
        self.result = None

    def execute(self, statement, parameters):
        self.calls.append((str(statement), dict(parameters)))
        if self.sql_error:
            raise RuntimeError(PRIVATE + repr(parameters))
        self.result = Result(self.factory(parameters))
        if self.after_execute:
            self.after_execute(self)
        return self.result

    def get_isolation_level(self):
        raise AssertionError("No hidden isolation SQL or reacquisition")

    def close(self):
        raise AssertionError("Caller owns connection")

    commit = rollback = close


class PostgresFullTextTests(unittest.TestCase):
    def setUp(self):
        self.corpus = Snapshot(CASE, (item(402, ("alpha " + PRIVATE).encode()), item(403, b"alpha beta")))
        self.connection = Connection()

    def retrieve(self, literal="alpha", corpus=None):
        return candidate.retrieve_postgres_full_text(self.connection, self.corpus if corpus is None else corpus, literal)

    def refusal(self, callback, code):
        with self.assertRaises(candidate.PostgresFullTextError) as caught:
            callback()
        self.assertEqual(caught.exception.code, code)
        self.assertIsNone(caught.exception.__context__)
        self.assertNotIn(PRIVATE, str(caught.exception) + repr(caught.exception) + "".join(traceback.format_exception(caught.exception)))

    def test_complete_ranked_membership_stable_tie_and_metadata_only(self):
        result = self.retrieve(PRIVATE)
        expected = sorted(candidate.document_identity(self.corpus, value.association_id) for value in self.corpus.items)
        self.assertEqual([value.document_identity for value in result.documents], expected)
        self.assertEqual([value.position for value in result.documents], [1, 2])
        self.assertEqual(result.match_count, 2)
        self.assertEqual(result.status, "ranked")
        self.assertTrue(result.scoreable)
        wire = result.canonical_json()
        for secret in (PRIVATE, CASE, self.corpus.items[0].association_id, "alpha beta", "content"):
            self.assertNotIn(secret, wire)
        self.assertEqual(result.identity, hashlib.sha256(wire.encode()).hexdigest())
        self.assertEqual(self.connection.result.close_calls, 1)
        self.assertEqual(self.connection.result.bounds, [10])
        self.assertFalse(self.connection.closed)
        with self.assertRaises(FrozenInstanceError):
            result.status = "changed"

    def test_reordered_corpus_has_identical_document_ids_result_and_parameters(self):
        first = self.retrieve()
        first_parameters = self.connection.calls[-1][1]
        second = self.retrieve(corpus=Snapshot(CASE, tuple(reversed(self.corpus.items))))
        self.assertEqual(first, second)
        self.assertEqual(first_parameters, self.connection.calls[-1][1])

    def test_no_terms_empty_corpus_and_no_matches_are_distinct(self):
        self.connection.factory = lambda params: response(params, nodes=0, hits=False)
        no_terms = self.retrieve("!!!")
        self.assertEqual(no_terms.status, "no_terms")
        self.assertFalse(no_terms.scoreable)
        self.assertIsNone(no_terms.match_count)
        self.assertEqual(no_terms.documents, ())
        self.connection.factory = lambda params: response(params, nodes=1, hits=False)
        empty = self.retrieve(corpus=Snapshot(CASE, ()))
        absent = self.retrieve("unmatched")
        zero_byte = self.retrieve(corpus=Snapshot(CASE, (item(404, b""),)))
        self.assertEqual((empty.status, absent.status, zero_byte.status), ("empty_corpus", "no_matches", "no_matches"))
        self.assertTrue(empty.scoreable and absent.scoreable)
        self.assertEqual((empty.match_count, absent.match_count), (0, 0))

    def test_literal_parser_operators_never_become_sql_or_tsquery_syntax(self):
        literal = "alpha | !beta:* ' OR 1=1 --"
        self.retrieve(literal)
        sql, params = self.connection.calls[0]
        self.assertEqual(sql, candidate.SEARCH_SQL)
        self.assertEqual(params["literal"], literal)
        self.assertNotIn(literal, sql)
        self.assertIn("pg_catalog.plainto_tsquery('pg_catalog.simple'::pg_catalog.regconfig,", sql)
        self.assertIn('document_id COLLATE pg_catalog."C" USING OPERATOR(pg_catalog.<)', sql)
        self.assertIn("pg_catalog.ts_rank_cd(lexemes, terms, 32::pg_catalog.int4)", sql)
        self.assertIn(PRIVATE, params["documents"])
        self.assertLessEqual(len(params["documents"].encode()), candidate.MAX_DOCUMENT_PARAMETER_BYTES)

    def test_query_bounds_and_types_refuse_without_sql(self):
        for value in (b"alpha", "", " ", "x" * 257, "α" * 129, "bad\x00query", True):
            self.refusal(lambda: self.retrieve(value), "invalid_query")
        self.assertEqual(self.connection.calls, [])

    def test_dead_or_non_postgres_connection_cannot_reacquire(self):
        for closed, invalidated in ((True, False), (False, True), (0, False), (False, None)):
            self.connection.closed, self.connection.invalidated = closed, invalidated
            self.refusal(self.retrieve, "invalid_connection")
        self.connection.closed = self.connection.invalidated = False
        self.connection.dialect.name = "sqlite"
        self.refusal(self.retrieve, "invalid_connection")
        self.assertEqual(self.connection.calls, [])

    def test_foreign_stale_scope_query_and_profile_metadata_are_rejected(self):
        for change in ({"corpus_identity": "0" * 64}, {"query_identity": "0" * 64}, {"encoding": "LATIN1"},
                       {"term_nodes": True}, {"supplied_count": 99}, {"matched_count": True}):
            self.connection.factory = lambda params: [value | change for value in response(params)]
            self.refusal(self.retrieve, "invalid_result")
            self.assertEqual(self.connection.result.close_calls, 1)

    def test_complete_count_membership_duplicate_and_order_validation(self):
        changes = [lambda rows: rows[:1], lambda rows: [rows[0], rows[0]], lambda rows: list(reversed(rows)),
                   lambda rows: [rows[0] | {"document_id": "0" * 64}, rows[1]],
                   lambda rows: [rows[0] | {"score": True}, rows[1]],
                   lambda rows: [rows[0] | {"score": candidate.MAX_SCORE + 1}, rows[1]],
                   lambda rows: [rows[0] | {"score": 1}, rows[1] | {"score": 2}]]
        for change in changes:
            self.connection.factory = lambda params: change(response(params))
            self.refusal(self.retrieve, "invalid_result")
            self.assertEqual(self.connection.result.close_calls, 1)

    def test_sentinel_and_bound_refusals_never_become_empty_success(self):
        for factory in (lambda params: [], lambda params: [value | {"term_nodes": 0} for value in response(params)],
                        lambda params: response(params) + response(params),
                        lambda params: [response(params)[0] | {"content": PRIVATE}]):
            self.connection.factory = factory
            self.refusal(self.retrieve, "invalid_result")
        self.connection.factory = lambda params: response(params) * 10
        self.refusal(self.retrieve, "query_unavailable")
        self.assertEqual(self.connection.result.close_calls, 1)

    def test_driver_fetch_close_and_invalidation_failures_are_redacted_and_settled(self):
        self.connection.sql_error = True
        self.refusal(self.retrieve, "query_unavailable")
        self.connection.sql_error = False
        for attribute in ("fetch_error", "close_error"):
            self.connection.after_execute = lambda conn: setattr(conn.result, attribute, True)
            self.refusal(self.retrieve, "query_unavailable")
            self.assertEqual(self.connection.result.close_calls, 1)
        self.connection.after_execute = lambda conn: setattr(conn, "invalidated", True)
        self.refusal(self.retrieve, "query_unavailable")
        self.assertEqual(self.connection.result.close_calls, 1)

    def test_public_corpus_admission_and_document_scope(self):
        forged = object.__new__(SuppliedEvidence)
        for key, value in vars(self.corpus.items[0]).items():
            object.__setattr__(forged, key, value)
        object.__setattr__(forged, "sha256", "0" * 64)
        self.refusal(lambda: self.retrieve(corpus=Snapshot(CASE, (forged,))), "invalid_corpus")
        self.refusal(lambda: candidate.document_identity(self.corpus, str(UUID(int=999))), "invalid_document")
        changed = Snapshot(CASE, (item(402, self.corpus.items[0].original_bytes, revision=2), self.corpus.items[1]))
        self.assertNotEqual(candidate.document_identity(self.corpus, self.corpus.items[0].association_id),
                            candidate.document_identity(changed, self.corpus.items[0].association_id))

    def test_maximum_document_boundary_has_complete_bounded_result(self):
        corpus = Snapshot(CASE, tuple(item(index) for index in range(500, 508)))
        result = self.retrieve(corpus=corpus)
        self.assertEqual(result.match_count, 8)
        self.assertEqual(self.connection.result.bounds, [10])
        self.assertEqual(self.connection.calls[0][1]["take"], 9)

    def test_no_tables_writes_connection_lifecycle_or_caller_sql(self):
        self.retrieve()
        sql = self.connection.calls[0][0]
        self.assertIn("pg_catalog.jsonb_to_recordset(CAST(:documents AS pg_catalog.jsonb))", sql)
        for forbidden in ("INSERT ", "UPDATE ", "DELETE ", "CREATE ", "FROM cases", "artifact_associations", "run_events"):
            self.assertNotIn(forbidden, sql)
        self.assertFalse(self.connection.closed)

    def test_catalog_resolution_is_explicit_without_session_or_transaction_changes(self):
        self.retrieve()
        sql = self.connection.calls[0][0]
        for function in ("plainto_tsquery", "to_tsvector", "jsonb_to_recordset", "round", "ts_rank_cd",
                         "numnode", "current_setting", "count"):
            calls = re.findall(r"(?:(\w+)\.)?\b" + function + r"\s*\(", sql)
            self.assertTrue(calls, function)
            self.assertTrue(all(schema == "pg_catalog" for schema in calls), function)
        for kind in ("regconfig", "text", "jsonb", "int4", "int8", "numeric"):
            self.assertIn("pg_catalog." + kind, sql)
        self.assertNotRegex(sql, r"::\s*(?:regconfig|text|jsonb|int4|int8|numeric|bigint)\b")
        self.assertNotRegex(sql, r"\bAS\s+(?:text|jsonb|bigint)\b")
        for operator in ("@@", "*", ">", "<"):
            self.assertIn("OPERATOR(pg_catalog." + operator + ")", sql)
        self.assertEqual(sql.count('COLLATE pg_catalog."C"'), 2)
        self.assertNotIn(" SET ", sql.upper())
        self.assertNotIn("set_config", sql)
        self.assertEqual(len(self.connection.calls), 1)
        self.assertEqual(self.connection.result.close_calls, 1)
        self.assertFalse(self.connection.closed)


if __name__ == "__main__":
    unittest.main(failfast=True)

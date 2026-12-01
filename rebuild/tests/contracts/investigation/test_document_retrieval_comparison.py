"""Real exact search plus public full-text adapter over explicit fake SQL rows."""
from dataclasses import replace
import hashlib
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import UUID

from infra.investigation import document_retrieval_comparison as comparison
from infra.investigation import exact_retrieval_baseline as baseline
from infra.investigation import postgres_full_text as postgres
from packages.contracts.investigation import exact_search as exact

CASE = str(UUID(int=801))
PRIVATE = "PRIVATE_DOCUMENT_FIXTURE_CONTENT"


def item(index, value):
    return exact.SuppliedEvidence(CASE, str(UUID(int=index)), 1, hashlib.sha256(value).hexdigest(), len(value), value)


class Result:
    def __init__(self, rows):
        self.rows, self.closed, self.bounds = rows, 0, []
    def mappings(self):
        return self
    def fetchmany(self, count):
        self.bounds.append(count)
        return self.rows[:count]
    def close(self):
        self.closed += 1


class Port:
    closed = invalidated = False
    dialect = SimpleNamespace(name="postgresql")
    def __init__(self):
        self.calls, self.results = [], []
        self.hits = {}
        self.no_terms = set()
        self.failure = None
        self.malformed = False
        self.after_execute = None
    def execute(self, sql, params):
        assert str(sql) == postgres.SEARCH_SQL
        self.calls.append(dict(params))
        if self.failure:
            raise self.failure
        supplied = json.loads(params["documents"])
        nodes = 0 if params["literal"] in self.no_terms else 1
        # Explicit port fixtures, independent of the gold label declarations.
        hits = self.hits.get(params["literal"], tuple((row["document_id"], 100000) for row in supplied)) if nodes else ()
        hits = sorted(hits, key=lambda row: (-row[1], row[0]))
        metadata = {"corpus_identity": params["corpus_identity"], "query_identity": params["query_identity"],
            "encoding": "UTF8", "term_nodes": nodes, "supplied_count": len(supplied), "matched_count": len(hits)}
        rows = [{**metadata, "document_id": doc, "score": score} for doc, score in hits]
        if not rows:
            rows = [{**metadata, "document_id": None, "score": None}]
        if self.malformed:
            rows[0]["matched_count"] += 1
        result = Result(rows)
        self.results.append(result)
        if self.after_execute:
            self.after_execute()
        return result
    def connect(self):
        raise AssertionError("No acquisition")
    def close(self):
        raise AssertionError("Caller owns SQL port")
    commit = rollback = close


class DocumentRetrievalComparison(unittest.TestCase):
    def setUp(self):
        self.a = item(802, ("alpha beta " + PRIVATE).encode())
        self.b = item(803, b"alpha separated beta")
        self.c = item(804, b"beta")
        self.corpus = exact.Snapshot(CASE, (self.a, self.b, self.c))
        self.ids = tuple(postgres.document_identity(self.corpus, value.association_id) for value in self.corpus.items)
        self.port = Port()
        self.port.hits["alpha beta"] = ((self.ids[0], 100000), (self.ids[1], 200000))
        self.port.hits["absent"] = ()
        self.addCleanup(self.settled)

    def settled(self):
        self.assertTrue(all(result.closed == 1 and result.bounds == [10] for result in self.port.results))
        self.assertFalse(self.port.closed)

    def fixtures(self, entries, *, corpus=None):
        corpus = self.corpus if corpus is None else corpus
        queries = baseline.QueryFixtures(CASE, corpus.identity, "evaluation", "doc-query-v1",
            tuple(baseline.QueryFixture(name, literal) for name, literal, gold in entries))
        labels = comparison.GoldDocumentLabels(CASE, corpus.identity, baseline.query_set_identity(queries), "evaluation", "doc-gold-v1",
            tuple(comparison.GoldQueryDocuments(name, baseline.query_fixture_identity(queries, name), gold) for name, literal, gold in entries))
        return queries, labels

    def run_comparison(self, queries, labels, corpus=None):
        return comparison.compare_document_retrieval(self.port, self.corpus if corpus is None else corpus, queries, labels)

    def refusal(self, callback, code):
        with self.assertRaises(comparison.DocumentComparisonError) as caught:
            callback()
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn(PRIVATE, str(caught.exception))

    def test_common_document_unit_identity_gold_blinding_and_rank_observation(self):
        queries, labels = self.fixtures([("private-fixture-id", "alpha beta", self.ids[:2])])
        with patch.object(exact, "search", wraps=exact.search) as literal, patch.object(
                postgres, "retrieve_postgres_full_text", wraps=postgres.retrieve_postgres_full_text) as full_text:
            report = self.run_comparison(queries, labels)
        literal.assert_called_once()
        full_text.assert_called_once()
        self.assertEqual(literal.call_args.args[1], full_text.call_args.args[2])
        self.assertEqual(literal.call_args.args[0], full_text.call_args.args[1])
        self.assertEqual(set(self.port.calls[0]), {"literal", "documents", "corpus_identity", "query_identity", "take"})
        self.assertEqual(len(json.loads(self.port.calls[0]["documents"])), 3)  # Gold never narrows SQL input.
        query = report.queries[0]
        self.assertEqual(query.exact.query_identity, query.postgres.query_identity)
        self.assertEqual(query.query_identity, baseline.query_fixture_identity(queries, "private-fixture-id"))
        self.assertEqual(query.exact.documents, (self.ids[0],))
        self.assertEqual(query.postgres.documents, tuple(sorted(self.ids[:2])))
        self.assertIsNone(query.exact.ranking)
        self.assertEqual([row.document_identity for row in query.postgres.ranking], [self.ids[1], self.ids[0]])
        self.assertEqual(query.scores.exact, baseline.Scores(1, 2, 1, 1, 0, baseline.Rate(1, 1), baseline.Rate(1, 2), baseline.Rate(2, 3)))
        self.assertEqual(query.scores.postgres.matched, 2)
        self.assertEqual(query.scores.delta.recall, comparison.SignedFraction(1, 2))
        self.assertEqual(query.scores.delta.f1, comparison.SignedFraction(1, 3))
        self.assertEqual(query.scores.delta.missing, -1)
        self.assertEqual(report.unit, "document_identity_sets_v1")
        for private in (PRIVATE, "alpha beta", "private-fixture-id", CASE, self.a.association_id):
            self.assertNotIn(private, report.canonical_json())

    def test_all_exact_ranges_complete_before_document_deduplication(self):
        value = item(805, b"x" * 128)
        corpus = exact.Snapshot(CASE, (value,))
        gold = (postgres.document_identity(corpus, value.association_id),)
        queries, labels = self.fixtures([("dedup", "x", gold)], corpus=corpus)
        with patch.object(exact, "search", wraps=exact.search) as shipped:
            report = self.run_comparison(queries, labels, corpus)
        self.assertEqual(shipped.call_count, 2)
        self.assertEqual(report.aggregate.exact.retrieved, 1)
        self.assertEqual(report.aggregate.postgres.retrieved, 1)
        self.assertEqual(report.aggregate.delta.matched, 0)

    def test_exact_truncation_never_scores_a_partial_document_set(self):
        for size in (129, 1001):
            value = item(805, b"x" * size)
            corpus = exact.Snapshot(CASE, (value,))
            queries, labels = self.fixtures([("capped", "x", (postgres.document_identity(corpus, value.association_id),))], corpus=corpus)
            report = self.run_comparison(queries, labels, corpus)
            self.assertEqual(report.queries[0].exact.status, "truncated")
            self.assertIsNone(report.queries[0].exact.documents)
            self.assertEqual(report.queries[0].postgres.status, "supported")
            self.assertIsNone(report.queries[0].scores)
            self.assertIsNone(report.aggregate)
            self.assertEqual(report.assessment_coverage, baseline.Rate(0, 1))

    def test_unsupported_no_terms_and_supported_empty_are_distinct(self):
        self.port.no_terms.add("!!!")
        queries, labels = self.fixtures([("unsupported", " ", ()), ("terms", "!!!", ()), ("empty", "absent", ())])
        report = self.run_comparison(queries, labels)
        by_id = {row.query_identity: row for row in report.queries}
        unsupported = by_id[baseline.query_fixture_identity(queries, "unsupported")]
        no_terms = by_id[baseline.query_fixture_identity(queries, "terms")]
        empty = by_id[baseline.query_fixture_identity(queries, "empty")]
        self.assertEqual((unsupported.exact.status, unsupported.postgres.status), ("unsupported", "unsupported"))
        self.assertEqual((no_terms.exact.status, no_terms.postgres.status), ("supported_empty", "no_terms"))
        self.assertIsNone(no_terms.postgres.documents)
        self.assertIsNone(no_terms.scores)
        self.assertEqual(empty.exact.documents, ())
        self.assertEqual(empty.postgres.documents, ())
        self.assertIsNotNone(empty.scores)
        self.assertIsNone(empty.scores.delta.precision)
        self.assertEqual(report.jointly_assessed, 1)
        self.assertEqual(len(self.port.calls), 2)  # Unsupported input never reaches SQL.

    def test_empty_corpus_and_known_zero_denominators(self):
        corpus = exact.Snapshot(CASE, ())
        queries, labels = self.fixtures([("empty", "alpha", ())], corpus=corpus)
        report = self.run_comparison(queries, labels, corpus)
        row = report.queries[0]
        self.assertEqual((row.exact.reason, row.postgres.reason), ("empty_corpus", "empty_corpus"))
        self.assertEqual(report.jointly_assessed, 1)
        self.assertEqual(report.aggregate.exact.matched, 0)
        self.assertIsNone(report.aggregate.exact.precision)
        self.assertIsNone(report.aggregate.delta.f1)

    def test_gold_unavailable_does_not_mean_empty(self):
        queries, labels = self.fixtures([("unlabelled", "alpha beta", None)])
        report = self.run_comparison(queries, labels)
        self.assertEqual((report.jointly_assessed, report.unlabelled), (0, 1))
        self.assertIsNone(report.aggregate)
        self.assertIsNone(report.queries[0].gold_identity)
        self.assertEqual(report.queries[0].exact.status, "supported")

    def test_aggregate_uses_identical_joint_cohort_only(self):
        queries, labels = self.fixtures([("positive", "alpha beta", self.ids[:2]), ("zero", "absent", ()), ("refused", " ", ())])
        report = self.run_comparison(queries, labels)
        self.assertEqual(report.assessment_coverage, baseline.Rate(2, 3))
        self.assertEqual(report.aggregate.exact.retrieved, 1)
        self.assertEqual(report.aggregate.postgres.retrieved, 2)
        self.assertEqual(report.aggregate.exact.expected, report.aggregate.postgres.expected)
        self.assertEqual(report.aggregate.exact.expected, 2)

    def test_signed_delta_direction_and_undefined_rate_deltas(self):
        queries, labels = self.fixtures([("extra", "alpha beta", (self.ids[0],))])
        report = self.run_comparison(queries, labels)
        self.assertEqual(report.aggregate.delta.precision, comparison.SignedFraction(-1, 2))
        self.assertEqual(report.aggregate.delta.f1, comparison.SignedFraction(-1, 3))
        self.port.hits["alpha beta"] = ()
        report = self.run_comparison(queries, labels)
        self.assertIsNone(report.aggregate.delta.precision)
        self.assertEqual(report.aggregate.delta.recall, comparison.SignedFraction(-1, 1))

    def test_pg_refusal_or_incomplete_response_keeps_both_scores_null(self):
        queries, labels = self.fixtures([("query", "alpha beta", self.ids[:2])])
        self.port.failure = RuntimeError(PRIVATE)
        report = self.run_comparison(queries, labels)
        self.assertEqual(report.queries[0].postgres.status, "unresolved")
        self.assertIsNone(report.queries[0].scores)
        self.assertNotIn(PRIVATE, report.canonical_json())
        self.port.failure, self.port.malformed = None, True
        report = self.run_comparison(queries, labels)
        self.assertEqual(report.queries[0].postgres.status, "unresolved")
        self.assertIsNone(report.aggregate)

    def test_stale_foreign_duplicate_labels_and_split_refuse_before_retrieval(self):
        queries, labels = self.fixtures([("query", "alpha beta", self.ids[:2])])
        for bad, code in ((replace(labels, split="development"), "stale_scope"),
                (replace(labels, corpus_identity="0" * 64), "stale_scope"),
                (replace(labels, labels=(replace(labels.labels[0], documents=("0" * 64,)),)), "invalid_labels"),
                (replace(labels, labels=(replace(labels.labels[0], documents=(self.ids[0],) * 2),)), "invalid_labels"),
                (replace(labels, labels=()), "invalid_labels")):
            with patch.object(exact, "search") as shipped:
                self.refusal(lambda: self.run_comparison(queries, bad), code)
                shipped.assert_not_called()
        self.assertEqual(self.port.calls, [])

    def test_deterministic_query_corpus_gold_order_and_version_identities(self):
        queries, labels = self.fixtures([("one", "alpha beta", self.ids[:2]), ("two", "absent", ())])
        first = self.run_comparison(queries, labels)
        reordered = replace(labels, labels=tuple(replace(value, documents=tuple(reversed(value.documents))) for value in reversed(labels.labels)))
        second = self.run_comparison(replace(queries, queries=tuple(reversed(queries.queries))), reordered,
                                     exact.Snapshot(CASE, tuple(reversed(self.corpus.items))))
        self.assertEqual(first, second)
        self.assertEqual(first.identity, second.identity)
        changed = self.run_comparison(queries, replace(labels, version="gold-v2"))
        self.assertNotEqual(first.gold_set_identity, changed.gold_set_identity)
        self.assertEqual(first.query_set_identity, changed.query_set_identity)

    def test_wrong_query_page_is_unresolved_not_false_empty(self):
        queries, labels = self.fixtures([("query", "alpha beta", self.ids[:2])])
        wrong = exact.search(self.corpus, "beta")
        with patch.object(exact, "search", return_value=wrong):
            report = self.run_comparison(queries, labels)
        self.assertEqual(report.queries[0].exact.status, "unresolved")
        self.assertIsNone(report.aggregate)

    def test_malformed_wrappers_and_callback_gold_are_fixed_without_callbacks(self):
        queries, labels = self.fixtures([("query", "alpha beta", self.ids[:2])])
        self.refusal(lambda: self.run_comparison(object.__new__(baseline.QueryFixtures), labels), "invalid_queries")
        self.refusal(lambda: self.run_comparison(queries, object.__new__(comparison.GoldDocumentLabels)), "invalid_labels")
        calls = []
        class Callback:
            def __hash__(self):
                calls.append("hash")
                return 0
            def __eq__(self, other):
                calls.append("eq")
                return False
        for bad in (replace(labels.labels[0], fixture_id=Callback()), replace(labels.labels[0], documents=(Callback(),))):
            self.refusal(lambda: self.run_comparison(queries, replace(labels, labels=(bad,))), "invalid_labels")
        self.assertEqual(calls, [])
        self.assertEqual(self.port.calls, [])

    def test_full_query_bound_report_is_finite(self):
        queries, labels = self.fixtures([("query-" + str(n), "alpha beta", self.ids[:2]) for n in range(16)])
        report = self.run_comparison(queries, labels)
        self.assertEqual(report.jointly_assessed, 16)
        self.assertEqual(len(self.port.calls), 16)
        self.assertLessEqual(len(report.canonical_json().encode()), comparison.MAX_REPORT_BYTES)

    def test_stateful_failed_sql_transaction_has_identical_execution_and_coverage(self):
        class FailedTransactionPort(Port):
            def __init__(self):
                super().__init__()
                self.failed_transaction = False
            def execute(self, sql, params):
                assert str(sql) == postgres.SEARCH_SQL
                if params["literal"] == "trigger":
                    self.failed_transaction = True
                if self.failed_transaction:
                    self.calls.append(dict(params))
                    raise RuntimeError(PRIVATE + " failed transaction")
                return super().execute(sql, params)
        queries, labels = self.fixtures([("a-positive", "alpha beta", self.ids[:2]),
            ("b-empty", "absent", ()), ("c-error", "trigger", ()), ("d-later", "later", ())])
        permutations = (queries.queries, tuple(reversed(queries.queries)),
                        (queries.queries[2], queries.queries[0], queries.queries[3], queries.queries[1]))
        reports = []
        for entries in permutations:
            port = FailedTransactionPort()
            port.hits = dict(self.port.hits)
            port.hits["later"] = ()
            with patch.object(exact, "search", wraps=exact.search) as literal:
                report = comparison.compare_document_retrieval(port, self.corpus, replace(queries, queries=entries),
                    replace(labels, labels=tuple(reversed(labels.labels))))
            self.assertEqual([call.args[1] for call in literal.call_args_list], ["alpha beta", "absent", "trigger", "later"])
            self.assertEqual([call["literal"] for call in port.calls], ["alpha beta", "absent", "trigger", "later"])
            self.assertEqual(report.assessment_coverage, baseline.Rate(2, 4))
            self.assertEqual(report.jointly_assessed, 2)
            self.assertTrue(port.failed_transaction)  # No caller rollback/recovery.
            self.assertTrue(all(result.closed == 1 for result in port.results))
            reports.append(report)
        self.assertEqual(reports[0], reports[1])
        self.assertEqual(reports[0], reports[2])

    def test_same_query_fingerprint_wrong_literal_slice_is_unresolved(self):
        queries, labels = self.fixtures([("query", "alpha beta", self.ids[:2])])
        page = exact.search(self.corpus, "alpha beta")
        forged = replace(page, matches=(replace(page.matches[0], start=1, end=11),))
        self.assertEqual(forged.query_fingerprint, page.query_fingerprint)
        self.assertEqual(len(self.a.original_bytes[1:11]), len("alpha beta".encode()))
        self.assertNotEqual(self.a.original_bytes[1:11], "alpha beta".encode())
        with patch.object(exact, "search", return_value=forged):
            report = self.run_comparison(queries, labels)
        outcome = report.queries[0]
        self.assertEqual(outcome.exact.status, "unresolved")
        self.assertEqual(outcome.exact.reason, "invalid_result")
        self.assertIsNone(outcome.exact.documents)
        self.assertEqual(outcome.postgres.status, "supported")
        self.assertIsNone(outcome.scores)
        self.assertIsNone(report.aggregate)


if __name__ == "__main__":
    unittest.main(failfast=True)

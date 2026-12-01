"""Prepared inject-only PostgreSQL candidate proof; no acquisition or CLI."""
import hashlib
import unittest
from uuid import uuid4

from packages.contracts.investigation.exact_search import Snapshot, SuppliedEvidence
from infra.investigation.postgres_full_text import retrieve_postgres_full_text, document_identity
from services.api.db import MIGRATION, migration_at
from tests.integration.core.worker_authority import snapshot, schema_projection


PRIVATE = b"PRIVATE_FULL_TEXT_FIXTURE_CONTENT"


class PostgresFullTextCoreProof(unittest.TestCase):
    engine = None  # Main explicitly supplies its owned disposable migrated engine.

    def setUp(self):
        if self.engine is None:
            raise RuntimeError("Main must inject a dedicated disposable PostgreSQL core engine")
        self.baseline = None
        self.addCleanup(self.preserve_state)
        with self.engine.connect() as conn:
            self.assertEqual(migration_at(conn), MIGRATION)
            self.baseline, self.schema = snapshot(conn), schema_projection(conn)
        case = str(uuid4())
        self.items = tuple(SuppliedEvidence(case, str(uuid4()), 1, hashlib.sha256(content).hexdigest(), len(content), content)
                           for content in (b"alpha beta " + PRIVATE, b"alpha beta " + PRIVATE, b"alpha " + PRIVATE))
        self.corpus = Snapshot(case, self.items)

    def preserve_state(self):
        try:
            if self.baseline is not None:
                with self.engine.connect() as conn:
                    self.assertEqual(snapshot(conn), self.baseline, "Candidate changed application rows")
                    self.assertEqual(schema_projection(conn), self.schema, "Candidate changed schema")
        finally:
            self.assertEqual(self.engine.pool.checkedout(), 0)

    def test_01_real_ranked_membership_stable_ties_and_reordering(self):
        expected = sorted(document_identity(self.corpus, item.association_id) for item in self.items[:2])
        with self.engine.connect() as conn:
            first = retrieve_postgres_full_text(conn, self.corpus, "alpha beta")
            second = retrieve_postgres_full_text(conn, Snapshot(self.corpus.case_id, tuple(reversed(self.items))), "alpha beta")
            self.assertEqual(first, second)
            self.assertEqual(first.status, "ranked")
            self.assertTrue(first.scoreable)
            self.assertEqual(first.match_count, 2)
            self.assertEqual([item.document_identity for item in first.documents], expected)
            self.assertEqual([item.position for item in first.documents], [1, 2])
            self.assertEqual(first.documents[0].score, first.documents[1].score)
            frequency_items = tuple(SuppliedEvidence(self.corpus.case_id, str(uuid4()), 1,
                hashlib.sha256(content).hexdigest(), len(content), content)
                for content in (b"alpha", b"alpha alpha alpha"))
            frequency_corpus = Snapshot(self.corpus.case_id, frequency_items)
            ranked = retrieve_postgres_full_text(conn, frequency_corpus, "alpha")
            self.assertEqual(ranked.match_count, 2)
            self.assertEqual([item.document_identity for item in ranked.documents],
                [document_identity(frequency_corpus, item.association_id) for item in reversed(frequency_items)])
            self.assertGreater(ranked.documents[0].score, ranked.documents[1].score)
            self.assertTrue(all(type(item.score) is int for item in ranked.documents))
            self.assertTrue(conn.in_transaction())
            self.assertFalse(conn.closed)
        wire = first.canonical_json()
        for private in (PRIVATE.decode(), "alpha beta", self.corpus.case_id, self.items[0].association_id):
            self.assertNotIn(private, wire)
        self.assertEqual(self.engine.pool.checkedout(), 0)

    def test_02_plain_literal_symbols_are_not_tsquery_operators(self):
        with self.engine.connect() as conn:
            plain = retrieve_postgres_full_text(conn, self.corpus, "alpha beta")
            symbols = retrieve_postgres_full_text(conn, self.corpus, "alpha | !beta")
            self.assertEqual(symbols.documents, plain.documents)
            self.assertEqual(symbols.match_count, 2)  # plainto AND, not OR/NOT.
            self.assertNotEqual(symbols.query_identity, plain.query_identity)
            all_alpha = retrieve_postgres_full_text(conn, self.corpus, "alpha")
            self.assertEqual({item.document_identity for item in all_alpha.documents},
                             {document_identity(self.corpus, item.association_id) for item in self.items})
            self.assertFalse(conn.closed)

    def test_03_no_terms_empty_corpus_and_no_match_are_distinct(self):
        with self.engine.connect() as conn:
            no_terms = retrieve_postgres_full_text(conn, self.corpus, "!!!")
            empty = retrieve_postgres_full_text(conn, Snapshot(self.corpus.case_id, ()), "alpha")
            no_match = retrieve_postgres_full_text(conn, self.corpus, "absentlexeme")
            empty_no_terms = retrieve_postgres_full_text(conn, Snapshot(self.corpus.case_id, ()), "!!!")
            self.assertEqual(no_terms.status, "no_terms")
            self.assertFalse(no_terms.scoreable)
            self.assertIsNone(no_terms.match_count)
            self.assertEqual(no_terms.documents, ())
            self.assertEqual((empty.status, no_match.status), ("empty_corpus", "no_matches"))
            self.assertTrue(empty.scoreable and no_match.scoreable)
            self.assertEqual((empty.match_count, no_match.match_count), (0, 0))
            self.assertEqual(empty_no_terms.status, "no_terms")
            self.assertIsNone(empty_no_terms.match_count)
            self.assertFalse(conn.closed)

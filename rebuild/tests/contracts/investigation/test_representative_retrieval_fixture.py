"""Actual exact search + actual public PG adapter; explicit synthetic SQL responses."""
from dataclasses import FrozenInstanceError, replace
import hashlib
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from infra.investigation import representative_retrieval_fixture as fixture
from infra.investigation import document_retrieval_comparison as comparison
from infra.investigation import exact_retrieval_baseline as baseline
from infra.investigation import postgres_full_text as postgres
from packages.contracts.investigation import exact_search as exact


# Protocol observations only, independently declared from GOLD_DOCUMENTS.
# They intentionally include decoys; they are not a PostgreSQL parser emulator.
PORT_OBSERVATIONS = {
    "EVT-0042": ("auth", "endpoint"), "ws-17": ("auth", "endpoint", "proxy"),
    "failed login": ("auth", "auth-variant", "runbook"),
    "FAILED LOGIN": ("auth", "auth-variant", "runbook"),
    "outcome=blocked": ("dns",), "blocked": ("dns", "proxy"),
    "powershell.exe": ("endpoint",), "192.0.2.41": ("auth",),
    "認証失敗": ("international",), "connexion refusée": ("international",),
    "café": (), "cafe\u0301": ("decomposed",), "EVT-9999": (), "!!!": (),
}


class Result:
    def __init__(self, rows):
        self.rows, self.closes, self.bounds = rows, 0, []
    def mappings(self):
        return self
    def fetchmany(self, count):
        self.bounds.append(count)
        return self.rows[:count]
    def close(self):
        self.closes += 1


class FakePort:
    closed = invalidated = False
    dialect = SimpleNamespace(name="postgresql")
    def __init__(self, supplied):
        self.calls, self.results = [], []
        self.ids = {d.key: postgres.document_identity(supplied.corpus, d.association_id) for d in fixture.DOCUMENTS}
    def execute(self, sql, params):
        assert str(sql) == postgres.SEARCH_SQL
        self.calls.append(dict(params))
        documents = json.loads(params["documents"])
        literal = params["literal"]
        selected = sorted(self.ids[key] for key in PORT_OBSERVATIONS[literal])
        meta = {"corpus_identity": params["corpus_identity"], "query_identity": params["query_identity"],
            "encoding": "UTF8", "term_nodes": 0 if literal == "!!!" else 1,
            "supplied_count": len(documents), "matched_count": len(selected)}
        result = Result([{**meta, "document_id": key, "score": 100000} for key in selected]
                        or [{**meta, "document_id": None, "score": None}])
        self.results.append(result)
        return result
    def close(self):
        raise AssertionError("Caller owns port")
    connect = commit = rollback = close


class RepresentativeFixtureTests(unittest.TestCase):
    def setUp(self):
        self.supplied = fixture.build_fixture()
        self.port = FakePort(self.supplied)
        self.addCleanup(self.settled)
    def settled(self):
        self.assertTrue(all(r.closes == 1 and r.bounds == [10] for r in self.port.results))
        self.assertIs(self.port.closed, False)
    def run_fixture(self):
        return comparison.compare_document_retrieval(self.port, self.supplied.corpus, self.supplied.queries, self.supplied.gold)
    def outcomes(self, report):
        observed = {q.query_identity: q for q in report.queries}
        return {q.fixture_id: observed[baseline.query_fixture_identity(self.supplied.queries, q.fixture_id)]
                for q in self.supplied.queries.queries}

    def test_bounded_fixed_bytes_versions_and_deterministic_scoped_identities(self):
        other = fixture.build_fixture()
        self.assertEqual(other, self.supplied)
        meta = self.supplied.metadata()
        self.assertEqual(meta, other.metadata())
        self.assertEqual((meta["documents"], meta["queries"], meta["labelled_queries"], meta["unlabelled_queries"]), (8, 16, 13, 3))
        self.assertLess(meta["corpus_bytes"], 4096)
        self.assertEqual(len({d.key for d in fixture.DOCUMENTS}), 8)
        self.assertEqual(len({q.fixture_id for q in fixture.QUERIES}), 16)
        for item in self.supplied.corpus.items:
            self.assertEqual(item.sha256, hashlib.sha256(item.original_bytes).hexdigest())
            self.assertEqual(item.declared_bytes, len(item.original_bytes))
            self.assertEqual(item.original_bytes.decode("utf-8").encode("utf-8"), item.original_bytes)
        with self.assertRaises(FrozenInstanceError):
            self.supplied.corpus = None
        self.assertEqual(self.port.calls, [])

    def test_real_public_protocol_gold_blinding_and_deterministic_order(self):
        with patch.object(exact, "search", wraps=exact.search) as search, patch.object(
                postgres, "retrieve_postgres_full_text", wraps=postgres.retrieve_postgres_full_text) as pg:
            report = fixture.compare_fixture(self.port)
        self.assertEqual(search.call_count, 16)
        self.assertEqual(pg.call_count, 16)
        self.assertEqual(len(self.port.calls), 14)  # Refused literals never enter SQL.
        for index, declaration in enumerate(fixture.QUERIES):
            self.assertEqual(search.call_args_list[index].args[:2], (self.supplied.corpus, declaration.literal))
            self.assertEqual(pg.call_args_list[index].args, (self.port, self.supplied.corpus, declaration.literal))
        for call in self.port.calls:
            self.assertEqual(set(call), {"literal", "documents", "corpus_identity", "query_identity", "take"})
            self.assertEqual(len(json.loads(call["documents"])), 8)
        self.assertEqual((report.query_count, report.jointly_assessed, report.unassessed, report.unlabelled), (16, 13, 3, 3))
        self.assertEqual(report.assessment_coverage, baseline.Rate(13, 16))
        second = self.run_fixture()
        self.assertEqual(report.canonical_json(), second.canonical_json())

    def test_hand_gold_decoys_case_difference_and_missing_normalization(self):
        outcomes = self.outcomes(self.run_fixture())
        phrase = outcomes["q03-auth-phrase"]
        self.assertEqual((phrase.scores.exact.matched, phrase.scores.exact.missing, phrase.scores.exact.extra), (1, 1, 1))
        self.assertEqual((phrase.scores.postgres.matched, phrase.scores.postgres.extra), (2, 1))
        case = outcomes["q04-case-variant"]
        self.assertEqual((case.scores.exact.retrieved, case.scores.exact.missing), (0, 2))
        self.assertIsNone(case.scores.exact.precision)
        blocked = outcomes["q06-ambiguous-token"]
        self.assertEqual((blocked.scores.exact.matched, blocked.scores.exact.extra), (1, 1))
        self.assertEqual(outcomes["q11-composed"].scores.exact.missing, 1)
        self.assertEqual(outcomes["q12-decomposed"].scores.exact.matched, 1)
        for key in ("q01-event-id", "q02-host-id", "q05-exact-outcome", "q07-process",
                    "q08-source-address", "q09-japanese", "q10-french"):
            self.assertEqual(outcomes[key].scores.exact.missing, 0)
            self.assertEqual(outcomes[key].scores.exact.extra, 0)

    def test_empty_gold_no_terms_and_unsupported_are_separate_unscored_outcomes(self):
        outcomes = self.outcomes(self.run_fixture())
        absent = outcomes["q13-absent-id"]
        self.assertEqual((absent.exact.status, absent.postgres.status), ("supported_empty", "supported_empty"))
        self.assertEqual(absent.scores.exact.expected, 0)
        self.assertIsNone(absent.scores.exact.precision)
        self.assertIsNone(absent.scores.exact.recall)
        self.assertIsNone(absent.scores.exact.f1)
        no_terms = outcomes["q14-no-terms"]
        self.assertEqual((no_terms.exact.status, no_terms.postgres.status), ("supported_empty", "no_terms"))
        self.assertIsNone(no_terms.scores)
        self.assertIsNone(no_terms.postgres.documents)
        for key in ("q15-empty", "q16-overlong"):
            self.assertEqual((outcomes[key].exact.status, outcomes[key].postgres.status), ("unsupported", "unsupported"))
            self.assertIsNone(outcomes[key].scores)
            self.assertIsNone(outcomes[key].exact.documents)

    def test_reports_metadata_only_no_payload_query_or_case_identifiers(self):
        wire = self.run_fixture().canonical_json()
        manifest = json.dumps(self.supplied.metadata(), sort_keys=True)
        for private in (fixture.CASE_ID, "authentication failure", "192.0.2.41", "EVT-0042", "認証失敗", "svc_backup"):
            self.assertNotIn(private, wire)
            self.assertNotIn(private, manifest)
        self.assertLess(len(wire.encode("ascii")), comparison.MAX_REPORT_BYTES)
        self.assertLess(len(manifest.encode()), 2048)
        self.assertEqual(self.supplied.metadata()["population_representativeness"], "unverified")

    def test_wrong_split_or_stale_gold_refuses_before_any_backend(self):
        for gold in (replace(self.supplied.gold, split="development"),
                     replace(self.supplied.gold, corpus_identity="0" * 64)):
            with self.assertRaises(comparison.DocumentComparisonError) as caught:
                comparison.compare_document_retrieval(self.port, self.supplied.corpus, self.supplied.queries, gold)
            self.assertEqual(caught.exception.code, "stale_scope")
        self.assertEqual(self.port.calls, [])

    def test_gold_changes_do_not_change_backend_inputs(self):
        self.run_fixture()
        original_calls = list(self.port.calls)
        changed = replace(self.supplied.gold, labels=tuple(replace(entry, documents=())
            if entry.documents is not None else entry for entry in self.supplied.gold.labels))
        comparison.compare_document_retrieval(self.port, self.supplied.corpus, self.supplied.queries, changed)
        self.assertEqual(original_calls, self.port.calls[len(original_calls):])


if __name__ == "__main__":
    unittest.main()

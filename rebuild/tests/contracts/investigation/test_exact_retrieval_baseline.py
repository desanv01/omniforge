"""Independent hand-labelled synthetic ranges through the shipped P10 search."""
from dataclasses import FrozenInstanceError, fields, replace
import hashlib
import json
import unittest
from unittest.mock import patch
from uuid import UUID

from packages.contracts.investigation import exact_search as exact
from infra.investigation import exact_retrieval_baseline as baseline


CASE, FIRST, SECOND = (str(UUID(int=value)) for value in (11, 12, 13))


def evidence(identifier, data, revision=1):
    return exact.SuppliedEvidence(CASE, identifier, revision, hashlib.sha256(data).hexdigest(), len(data), data)


class ExactRetrievalBaseline(unittest.TestCase):
    def setUp(self):
        self.first = evidence(FIRST, "αxαx".encode())
        self.second = evidence(SECOND, b"aba PRIVATE_CORPUS_CONTENT")
        self.corpus = exact.Snapshot(CASE, (self.first, self.second))

    def label(self, item, start, end):
        return baseline.ExpectedRange(item.association_id, item.revision, item.sha256, start, end)

    def fixtures(self, definitions, *, corpus=None):
        corpus = corpus or self.corpus
        queries = baseline.QueryFixtures(CASE, corpus.identity, "evaluation", "query-fixtures-v1",
            tuple(baseline.QueryFixture(name, literal) for name, literal, status, ranges in definitions))
        labels = baseline.LabelFixtures(CASE, corpus.identity, baseline.query_set_identity(queries), "evaluation", "hand-labels-v1",
            tuple(baseline.ExpectedQuery(name, baseline.query_fixture_identity(queries, name), status, tuple(ranges))
                  for name, literal, status, ranges in definitions))
        return queries, labels

    def refused(self, callback, code):
        with self.assertRaises(baseline.BaselineError) as caught:
            callback()
        self.assertEqual(caught.exception.code, code)
        self.assertNotIn("PRIVATE", str(caught.exception))

    def test_exact_multibyte_hand_labels_and_no_gold_given_to_search(self):
        q, labels = self.fixtures([("private-query-id", "α", "labelled", [self.label(self.first, 0, 2), self.label(self.first, 3, 5)])])
        real = exact.search
        with patch.object(exact, "search", wraps=real) as shipped:
            report = baseline.evaluate(self.corpus, q, labels)
        shipped.assert_called_once()
        args, kwargs = shipped.call_args
        self.assertIs(type(args[0]), exact.Snapshot)
        self.assertEqual(args[0], self.corpus)
        self.assertEqual(args[1], "α")
        self.assertEqual(kwargs, {"limit": 100, "cursor": None})
        self.assertEqual(report.micro_scores, baseline.Scores(2, 2, 2, 0, 0, baseline.Rate(2, 2), baseline.Rate(2, 2), baseline.Rate(4, 4)))
        self.assertEqual(report.outcomes[0].status, "exact")
        self.assertEqual(report.assessment_coverage, baseline.Rate(1, 1))
        wire = report.canonical_json()
        for private in ("α", "private-query-id", "PRIVATE_CORPUS_CONTENT", CASE, FIRST, SECOND):
            self.assertNotIn(private, wire)
        self.assertLess(len(wire.encode()), baseline.MAX_REPORT_BYTES)
        self.assertEqual(hashlib.sha256(wire.encode()).hexdigest(), report.identity)
        with self.assertRaises(FrozenInstanceError):
            report.query_count = 99

    def test_missing_extra_exact_counts_and_micro_rates(self):
        # Wrong alpha range is an independent hand label, not silently corrected
        # against the text. It creates one missing and one extra exact range.
        q, labels = self.fixtures([
            ("alpha", "α", "labelled", [self.label(self.first, 0, 2), self.label(self.first, 2, 3)]),
            ("latin", "a", "labelled", [self.label(self.second, 0, 1), self.label(self.second, 2, 3)]),
            ("empty", "absent", "labelled", []),
        ])
        report = baseline.evaluate(self.corpus, q, labels)
        self.assertEqual((report.query_count, report.assessed_queries, report.exact_queries), (3, 3, 2))
        self.assertEqual((report.queries_with_missing, report.queries_with_extra), (1, 1))
        self.assertEqual(report.micro_scores, baseline.Scores(4, 4, 3, 1, 1, baseline.Rate(3, 4), baseline.Rate(3, 4), baseline.Rate(6, 8)))
        self.assertEqual(report.exact_query_rate, baseline.Rate(2, 3))

    def test_denominator_zero_is_absent_and_known_empty_is_scored(self):
        q, labels = self.fixtures([("absent", "none", "labelled", [])])
        report = baseline.evaluate(self.corpus, q, labels)
        self.assertEqual(report.outcomes[0].status, "exact")
        self.assertEqual(report.micro_scores.retrieved, 0)
        self.assertIsNone(report.micro_scores.precision)
        self.assertIsNone(report.micro_scores.recall)
        self.assertIsNone(report.micro_scores.f1)
        self.assertEqual(report.exact_query_rate, baseline.Rate(1, 1))

    def test_missing_only_and_extra_only_keep_distinct_denominators(self):
        q, labels = self.fixtures([("missing", "absent", "labelled", [self.label(self.first, 0, 2)]),
                                   ("extra", "α", "labelled", [])])
        report = baseline.evaluate(self.corpus, q, labels)
        scores = [row.scores for row in report.outcomes]
        missing = next(score for score in scores if score.missing)
        extra = next(score for score in scores if score.extra)
        self.assertEqual((missing.retrieved, missing.expected, missing.missing, missing.extra), (0, 1, 1, 0))
        self.assertIsNone(missing.precision)
        self.assertEqual(missing.recall, baseline.Rate(0, 1))
        self.assertEqual((extra.retrieved, extra.expected, extra.missing, extra.extra), (2, 0, 0, 2))
        self.assertEqual(extra.precision, baseline.Rate(0, 2))
        self.assertIsNone(extra.recall)
        self.assertEqual((report.queries_with_missing, report.queries_with_extra), (1, 1))

    def test_explicit_unresolved_and_unsupported_closed_query_coverage(self):
        q, labels = self.fixtures([("invalid", " ", "unsupported", []),
            ("no-labels", "α", "unresolved", []), ("disagreement", "a", "unsupported", [])])
        report = baseline.evaluate(self.corpus, q, labels)
        self.assertEqual((report.unsupported_queries, report.unresolved_queries, report.assessed_queries), (1, 2, 0))
        self.assertIsNone(report.micro_scores)
        self.assertIsNone(report.exact_query_rate)
        self.assertEqual(report.assessment_coverage, baseline.Rate(0, 3))
        self.assertTrue(all(row.scores is None and row.result_identity is None for row in report.outcomes))
        self.assertEqual({row.reason for row in report.outcomes}, {"query_not_supported", "labels_unavailable", "support_disagreement"})

    def test_result_limit_and_shipped_refusal_never_look_empty(self):
        for size, reason in ((129, "result_cap"), (1001, "search_cap")):
            corpus = exact.Snapshot(CASE, (evidence(FIRST, b"x" * size),))
            q, labels = self.fixtures([("cap", "x", "labelled", [])], corpus=corpus)
            with self.subTest(size=size):
                report = baseline.evaluate(corpus, q, labels)
                self.assertEqual(report.outcomes[0].status, "unresolved")
                self.assertEqual(report.outcomes[0].reason, reason)
                self.assertIsNone(report.micro_scores)
                self.assertIsNone(report.outcomes[0].scores)
                self.assertEqual(report.exact_queries, 0)

    def test_128_result_boundary_uses_two_bounded_real_pages(self):
        item = evidence(FIRST, b"x" * 128)
        corpus = exact.Snapshot(CASE, (item,))
        q, labels = self.fixtures([("boundary", "x", "labelled", [self.label(item, n, n + 1) for n in range(128)])], corpus=corpus)
        with patch.object(exact, "search", wraps=exact.search) as shipped:
            report = baseline.evaluate(corpus, q, labels)
        self.assertEqual(shipped.call_count, 2)
        self.assertEqual(report.micro_scores.matched, 128)
        self.assertEqual(report.exact_queries, 1)

    def test_foreign_stale_corpus_split_and_query_labels_refused(self):
        q, labels = self.fixtures([("alpha", "α", "labelled", [])])
        for changed in (replace(labels, case_id=str(UUID(int=999))), replace(labels, split="development"),
                        replace(labels, corpus_identity="0" * 64), replace(labels, query_set_identity="0" * 64)):
            self.refused(lambda: baseline.evaluate(self.corpus, q, changed), "stale_scope")
        stale = exact.Snapshot(CASE, (evidence(FIRST, self.first.original_bytes, revision=2), self.second))
        self.refused(lambda: baseline.evaluate(stale, q, labels), "stale_scope")
        changed_query = replace(q, queries=(baseline.QueryFixture("alpha", "x"),))
        self.refused(lambda: baseline.evaluate(self.corpus, changed_query, labels), "stale_scope")
        forged = replace(labels, labels=(replace(labels.labels[0], query_identity="0" * 64),))
        self.refused(lambda: baseline.evaluate(self.corpus, q, forged), "invalid_labels")

    def test_foreign_stale_duplicate_or_out_of_bounds_ranges_refused_before_search(self):
        q, labels = self.fixtures([("alpha", "α", "labelled", [self.label(self.first, 0, 2)])])
        good = labels.labels[0].ranges[0]
        for ranges in ((replace(good, association_id=str(UUID(int=999))),), (replace(good, revision=2),),
                       (replace(good, sha256="0" * 64),), (replace(good, end=999),), (good, good)):
            bad = replace(labels, labels=(replace(labels.labels[0], ranges=ranges),))
            with patch.object(exact, "search") as shipped:
                self.refused(lambda: baseline.evaluate(self.corpus, q, bad), "invalid_labels")
                shipped.assert_not_called()

    def test_complete_label_set_and_fixed_fixture_admission(self):
        q, labels = self.fixtures([("alpha", "α", "labelled", [])])
        for bad in (replace(labels, labels=()), replace(labels, labels=labels.labels * 2),
                    replace(labels, labels=(replace(labels.labels[0], status="implicit-empty"),))):
            self.refused(lambda: baseline.evaluate(self.corpus, q, bad), "invalid_labels")
        for bad in (replace(q, split="PRIVATE_SPLIT"), replace(q, schema_version=True), replace(q, queries=q.queries * 17),
                    replace(q, queries=(baseline.QueryFixture("alpha", "x" * 513),))):
            self.refused(lambda: baseline.evaluate(self.corpus, bad, labels), "invalid_queries")

    def test_readmission_rejects_forged_bytes_and_finite_corpus_limits(self):
        forged = object.__new__(exact.SuppliedEvidence)
        for name, value in vars(self.first).items():
            object.__setattr__(forged, name, value)
        object.__setattr__(forged, "sha256", "0" * 64)
        self.refused(lambda: baseline.admit_corpus(exact.Snapshot(CASE, (forged,))), "invalid_corpus")
        items = tuple(evidence(str(UUID(int=n)), b"a") for n in range(100, 109))
        self.refused(lambda: baseline.admit_corpus(exact.Snapshot(CASE, items)), "invalid_corpus")
        items = tuple(evidence(str(UUID(int=n)), b"a" * (128 * 1024)) for n in range(100, 103))
        self.refused(lambda: baseline.admit_corpus(exact.Snapshot(CASE, items)), "invalid_corpus")

    def test_ordering_and_versioned_identities_are_deterministic(self):
        q, labels = self.fixtures([("alpha", "α", "labelled", [self.label(self.first, 3, 5), self.label(self.first, 0, 2)]),
                                  ("latin", "a", "labelled", [self.label(self.second, 0, 1), self.label(self.second, 2, 3)])])
        first = baseline.evaluate(self.corpus, q, labels)
        reordered_labels = replace(labels, labels=tuple(replace(row, ranges=tuple(reversed(row.ranges))) for row in reversed(labels.labels)))
        second = baseline.evaluate(exact.Snapshot(CASE, tuple(reversed(self.corpus.items))),
                                   replace(q, queries=tuple(reversed(q.queries))), reordered_labels)
        self.assertEqual(first, second)
        self.assertEqual(first.identity, second.identity)
        self.assertEqual([row.query_identity for row in first.outcomes], sorted(row.query_identity for row in first.outcomes))
        changed = baseline.evaluate(self.corpus, q, replace(labels, version="hand-labels-v2"))
        self.assertNotEqual(first.label_set_identity, changed.label_set_identity)
        self.assertEqual(first.query_set_identity, changed.query_set_identity)

    def test_unexpected_error_or_invalid_result_is_unresolved_and_redacted(self):
        q, labels = self.fixtures([("alpha", "α", "labelled", [])])
        for failure in (RuntimeError("PRIVATE_DRIVER_TEXT"), exact.ExactSearchError("PRIVATE_REFUSAL_TEXT")):
            with patch.object(exact, "search", side_effect=failure):
                report = baseline.evaluate(self.corpus, q, labels)
            self.assertEqual(report.outcomes[0].status, "unresolved")
            self.assertIsNone(report.micro_scores)
            self.assertNotIn("PRIVATE", report.canonical_json())
        page = exact.search(self.corpus, "α")
        with patch.object(exact, "search", return_value=replace(page, total_matches=0)):
            report = baseline.evaluate(self.corpus, q, labels)
        self.assertEqual(report.outcomes[0].reason, "invalid_result")
        self.assertIsNone(report.micro_scores)

    def test_empty_corpus_is_explicit_and_different_from_refusal(self):
        corpus = exact.Snapshot(CASE, ())
        q, labels = self.fixtures([("empty", "x", "labelled", [])], corpus=corpus)
        report = baseline.evaluate(corpus, q, labels)
        self.assertEqual(report.assessed_queries, 1)
        self.assertEqual(report.outcomes[0].status, "exact")
        self.assertEqual(report.micro_scores.expected, 0)
        self.assertIsNone(report.micro_scores.recall)

    def test_missing_exact_wrapper_slots_always_use_fixed_admission_errors(self):
        q, labels = self.fixtures([("alpha", "α", "labelled", [self.label(self.first, 0, 2)])])
        for original, expected in ((q, "invalid_queries"), (labels, "invalid_labels"),
                                   (q.queries[0], "invalid_queries"), (labels.labels[0], "invalid_labels"),
                                   (labels.labels[0].ranges[0], "invalid_labels")):
            names = tuple(field.name for field in fields(original))
            for omitted in (None, *names):
                forged = object.__new__(type(original))
                if omitted is not None:
                    for name in names:
                        if name != omitted:
                            object.__setattr__(forged, name, getattr(original, name))
                qq, ll = q, labels
                if type(original) is baseline.QueryFixtures:
                    qq = forged
                elif type(original) is baseline.LabelFixtures:
                    ll = forged
                elif type(original) is baseline.QueryFixture:
                    qq = replace(q, queries=(forged,))
                elif type(original) is baseline.ExpectedQuery:
                    ll = replace(labels, labels=(forged,))
                else:
                    ll = replace(labels, labels=(replace(labels.labels[0], ranges=(forged,)),))
                with self.subTest(kind=type(original).__name__, omitted=omitted), patch.object(exact, "search") as shipped:
                    self.refused(lambda: baseline.evaluate(self.corpus, qq, ll), expected)
                    shipped.assert_not_called()
        self.refused(lambda: baseline.query_set_identity(object.__new__(baseline.QueryFixtures)), "invalid_queries")

    def test_gold_and_wrapper_callback_values_are_never_hashed_compared_or_encoded(self):
        callbacks = []
        class Callback:
            def __hash__(self):
                callbacks.append("hash")
                return hash(FIRST)
            def __eq__(self, other):
                callbacks.append("equality")
                return False
            def __len__(self):
                callbacks.append("length")
                return 1
        class CallbackText(str):
            def encode(self, *args, **kwargs):
                callbacks.append("encode")
                raise AssertionError("Caller encode forbidden")
            def __hash__(self):
                callbacks.append("text_hash")
                return super().__hash__()
            def __eq__(self, other):
                callbacks.append("text_equality")
                return super().__eq__(other)
        q, labels = self.fixtures([("alpha", "α", "labelled", [self.label(self.first, 0, 2)])])
        for field in ("fixture_id", "query_identity", "status", "ranges"):
            forged = replace(labels.labels[0], **{field: Callback()})
            self.refused(lambda: baseline.evaluate(self.corpus, q, replace(labels, labels=(forged,))), "invalid_labels")
        for field in ("association_id", "revision", "sha256", "start", "end"):
            forged = replace(labels.labels[0].ranges[0], **{field: Callback()})
            ll = replace(labels, labels=(replace(labels.labels[0], ranges=(forged,)),))
            self.refused(lambda: baseline.evaluate(self.corpus, q, ll), "invalid_labels")
        for wrapper, field, value in ((q, "split", Callback()), (q, "queries", Callback()),
                (labels, "split", Callback()), (labels, "query_set_identity", Callback()),
                (q, "queries", (baseline.QueryFixture("alpha", CallbackText("α")),))):
            forged = replace(wrapper, **{field: value})
            expected = "invalid_queries" if type(wrapper) is baseline.QueryFixtures else "invalid_labels"
            self.refused(lambda: baseline.evaluate(self.corpus, forged if type(wrapper) is baseline.QueryFixtures else q,
                          forged if type(wrapper) is baseline.LabelFixtures else labels), expected)
        bad_range = replace(labels.labels[0].ranges[0], association_id=CallbackText(FIRST))
        self.refused(lambda: baseline.evaluate(self.corpus, q,
            replace(labels, labels=(replace(labels.labels[0], ranges=(bad_range,)),))), "invalid_labels")
        self.assertEqual(callbacks, [])

    def test_oversized_literal_character_and_utf8_admission_bounds(self):
        q, labels = self.fixtures([("alpha", "α", "labelled", [])])
        for literal in ("x" * 100000, "x" * 513, "α" * 257):
            qq = replace(q, queries=(baseline.QueryFixture("alpha", literal),))
            with patch.object(exact, "search") as shipped:
                self.refused(lambda: baseline.evaluate(self.corpus, qq, labels), "invalid_queries")
                shipped.assert_not_called()
        # Within fixture admission but unsupported by P10's tighter literal cap.
        qq, ll = self.fixtures([("bounded", "x" * 512, "unsupported", [])])
        report = baseline.evaluate(self.corpus, qq, ll)
        self.assertEqual(report.unsupported_queries, 1)
        self.assertIsNone(report.micro_scores)

    def test_admitted_values_are_detached_before_search(self):
        q, labels = self.fixtures([("alpha", "α", "labelled", [self.label(self.first, 0, 2)])])
        expected = baseline.evaluate(self.corpus, q, labels)
        real = exact.search
        def mutate(*args, **kwargs):
            object.__setattr__(q, "split", "development")
            object.__setattr__(q, "version", "PRIVATE_CHANGED_VERSION")
            object.__setattr__(q.queries[0], "literal", "different")
            object.__setattr__(labels, "version", "PRIVATE_CHANGED_LABEL_VERSION")
            object.__setattr__(labels.labels[0].ranges[0], "start", 1)
            return real(*args, **kwargs)
        with patch.object(exact, "search", side_effect=mutate):
            report = baseline.evaluate(self.corpus, q, labels)
        self.assertEqual(report, expected)

    def test_forged_corpus_maps_are_bounded_and_colliding_keys_never_dispatch(self):
        callbacks = []
        class Key:
            def __hash__(self):
                callbacks.append("hash")
                return hash("case_id")
            def __eq__(self, other):
                callbacks.append("equality")
                return False
        for kind, original in ((exact.Snapshot, self.corpus), (exact.SuppliedEvidence, self.first)):
            forged = object.__new__(kind)
            mapping = dict(vars(original))
            mapping.pop("case_id")
            mapping[Key()] = CASE
            object.__setattr__(forged, "__dict__", mapping)
            callbacks.clear()
            if kind is exact.Snapshot:
                corpus = forged
            else:
                corpus = object.__new__(exact.Snapshot)
                object.__setattr__(corpus, "case_id", CASE)
                object.__setattr__(corpus, "items", (forged,))
            self.refused(lambda: baseline.admit_corpus(corpus), "invalid_corpus")
            self.assertEqual(callbacks, [])
            mapping = dict(vars(original))
            mapping.update({"extra_" + str(n): None for n in range(100)})
            object.__setattr__(forged, "__dict__", mapping)
            self.refused(lambda: baseline.admit_corpus(corpus), "invalid_corpus")

    def test_requested_query_digest_schema_and_coverage_bind_real_pages(self):
        q, labels = self.fixtures([("alpha", "α", "labelled", [])])
        right = exact.search(self.corpus, "α")
        wrong_query = exact.search(self.corpus, "x")
        for page in (wrong_query, replace(right, schema_version=2), replace(right, schema_version=True),
                     replace(right, coverage="whole_case")):
            with patch.object(exact, "search", return_value=page):
                report = baseline.evaluate(self.corpus, q, labels)
            self.assertEqual(report.outcomes[0].reason, "invalid_result")
            self.assertIsNone(report.micro_scores)
        for literal in ("α", "x", "a", 'quote"', "back\\slash"):
            qq, ll = self.fixtures([("parity", literal, "labelled", [])])
            report = baseline.evaluate(self.corpus, qq, ll)
            self.assertEqual(report.assessed_queries, 1)
            self.assertEqual(exact.search(self.corpus, literal).query_fingerprint,
                             baseline._digest(["utf8-literal-overlapping-v1", literal]))

    def test_result_scalar_callbacks_and_missing_fields_are_unresolved(self):
        callbacks = []
        class Callback:
            def __hash__(self):
                callbacks.append("hash")
                return hash(FIRST)
            def __eq__(self, other):
                callbacks.append("equality")
                return False
            def __len__(self):
                callbacks.append("length")
                return 0
        q, labels = self.fixtures([("alpha", "α", "labelled", [])])
        page = exact.search(self.corpus, "α")
        bad_pages = [replace(page, **{name: Callback()}) for name in
            ("case_id", "snapshot_identity", "query_fingerprint", "matches", "total_matches", "next_cursor", "coverage")]
        for name in ("association_id", "revision", "sha256", "start", "end", "location_id"):
            bad_pages.append(replace(page, matches=(replace(page.matches[0], **{name: Callback()}),)))
        bad_pages.append(object.__new__(exact.SearchPage))
        for bad in bad_pages:
            with patch.object(exact, "search", return_value=bad):
                report = baseline.evaluate(self.corpus, q, labels)
            self.assertEqual(report.outcomes[0].status, "unresolved")
            self.assertEqual(report.outcomes[0].reason, "invalid_result")
            self.assertIsNone(report.micro_scores)
        self.assertEqual(callbacks, [])


if __name__ == "__main__":
    unittest.main(failfast=True)

"""Supplied numeric boundary/math tests; no model, encoder or backend emulator."""
from dataclasses import FrozenInstanceError, replace
import hashlib
import json
import math
import struct
import unittest
from unittest.mock import patch

from infra.investigation import vector_benchmark_fixture as benchmark
from infra.investigation.exact_retrieval_baseline import Rate, query_set_identity
from packages.contracts.investigation import embedding_observation as numeric
from packages.contracts.investigation.exact_search import Snapshot, SuppliedEvidence


def axis(index=0, sign=1.0):
    return tuple(sign if position == index else 0.0 for position in range(384))


class EmbeddingTests(unittest.TestCase):
    def setUp(self):
        self.fixture = benchmark.build_fixture()
        self.recipe = numeric.Recipe('a'*64, 'b'*64, 'c'*64, 'd'*64)
        self.selected = self.fixture.development

    def observe(self, subject, values=None, recipe=None):
        recipe = recipe or self.recipe
        return numeric.observe(subject, recipe, axis() if values is None else values, expected_recipe_sha256=recipe.identity)

    def split_observations(self, selected):
        # Independent synthetic numeric declarations by association ordinal, not
        # from the gold table and not presented as an encoder's observations.
        originals = sorted(selected.corpus.items, key=lambda row: row.association_id)
        docs = tuple(self.observe(numeric.document_subject(selected.corpus, item.association_id,
            expected_corpus_sha256=selected.corpus.identity), axis(index)) for index, item in enumerate(originals))
        coordinates = (0, 1, 2, 3) if selected.name == 'development' else (0, 1, 3, 4, 0, 0)
        queries = tuple(self.observe(subject, axis(coordinates[index])) for index, subject in enumerate(selected.query_subjects))
        return docs, queries

    def evaluate(self, selected=None, documents=None, queries=None, expected=None):
        selected = selected or self.selected
        docs, supplied_queries = self.split_observations(selected)
        return benchmark.evaluate_split(selected.name, self.recipe, docs if documents is None else documents,
            supplied_queries if queries is None else queries,
            expected_fixture_sha256=self.fixture.identity if expected is None else expected)

    def assert_fixed(self, action):
        with self.assertRaises(numeric.EmbeddingObservationError) as caught: action()
        self.assertIsNone(caught.exception.__context__); self.assertIsNone(caught.exception.__cause__)
        self.assertEqual(str(caught.exception), 'Supplied embedding observation refused.')

    def test_little_endian_binary32_positive_zero_and_underflow(self):
        values = list(axis()); values[1] = -0.0; values[2] = -1e-300
        raw = numeric.canonical_vector(tuple(values))
        self.assertEqual(len(raw), 1536)
        self.assertEqual(raw[:4], b'\x00\x00\x80\x3f')
        self.assertEqual(raw[4:], b'\x00'*1532)
        self.assertEqual(raw, numeric.canonical_vector(axis()))
        observation = self.observe(self.selected.subjects[0], tuple(values))
        self.assertEqual(observation.vector_sha256, hashlib.sha256(raw).hexdigest())
        self.assertEqual(math.copysign(1.0, observation.components[1]), 1.0)
        self.assertEqual(math.copysign(1.0, observation.components[2]), 1.0)
        self.assertEqual(observation.metadata()['encoding'], numeric.ENCODING)

    def test_rounding_is_float32_and_normalization_checked_after_rounding(self):
        values = (0.1, math.sqrt(0.99))+(0.0,)*382
        observed = self.observe(self.selected.subjects[0], values)
        self.assertEqual(observed.components[0], struct.unpack('<f', struct.pack('<f', 0.1))[0])
        self.assertNotEqual(observed.components[0], values[0])
        self.assertEqual(numeric.canonical_vector(observed.components), numeric.canonical_vector(values))
        with self.assertRaises(FrozenInstanceError): observed.vector_sha256 = '0'*64

    def test_numeric_bounds_shapes_bool_integer_nonfinite_zero_and_nonnormalized_refused(self):
        invalid = [(), axis()[:-1], axis()+(0.0,), list(axis()), (0.0,)*384,
            (0.5,)+(0.0,)*383]
        invalid.extend((value,)+(0.0,)*383 for value in (True, 1, float('nan'), float('inf'), -float('inf'), 1e300))
        for values in invalid:
            with self.subTest(kind=type(values).__name__): self.assert_fixed(lambda: numeric.canonical_vector(values))

    def test_forged_nested_fields_have_no_copy_or_serialization_hooks(self):
        hooks = []
        class Hook:
            def __deepcopy__(self, memo): hooks.append('copy'); raise AssertionError()
            def __str__(self): hooks.append('str'); raise AssertionError()
        class Hostile(str):
            def __hash__(self): hooks.append('hash'); raise AssertionError()
            def __eq__(self, other): hooks.append('eq'); raise AssertionError()
        forged = replace(self.recipe, transform_sha256=Hook())
        self.assert_fixed(lambda: forged.identity)
        self.assert_fixed(lambda: replace(self.recipe, model_artifacts_sha256=Hostile('a'*64)).identity)
        valid = self.observe(self.selected.subjects[0])
        for bad in (replace(valid, subject=replace(valid.subject, original_sha256=Hook())),
                replace(valid, components=(Hook(),)+(0.0,)*383), replace(valid, vector_sha256=Hostile('a'*64))):
            with patch.object(numeric.json, 'dumps', side_effect=AssertionError('must not serialize')) as serialize:
                self.assert_fixed(bad.metadata)
                serialize.assert_not_called()
        self.assertFalse(hooks)

    def test_wholly_or_partially_uninitialized_exact_objects_fixed_detached(self):
        for model, action in ((numeric.Recipe, lambda value: value.identity),
                (numeric.Subject, lambda value: value.identity),
                (numeric.VectorObservation, lambda value: value.metadata()),
                (numeric.Ranking, numeric.admit_ranking)):
            value = object.__new__(model)
            self.assert_fixed(lambda: action(value))
            first = model.__dataclass_fields__
            object.__setattr__(value, next(iter(first)), 'partial')
            self.assert_fixed(lambda: action(value))

    def test_original_bytes_scope_revision_and_recipe_identity_are_bound(self):
        corpus = self.selected.corpus; item = corpus.items[0]
        subject = numeric.document_subject(corpus, item.association_id, expected_corpus_sha256=corpus.identity)
        self.assertEqual(subject.original_sha256, item.sha256)
        changed_raw = b'Changed authoritative original.'
        replacement = SuppliedEvidence(item.case_id, item.association_id, 2, hashlib.sha256(changed_raw).hexdigest(), len(changed_raw), changed_raw)
        changed = Snapshot(corpus.case_id, (replacement,)+corpus.items[1:])
        self.assert_fixed(lambda: numeric.document_subject(changed, item.association_id, expected_corpus_sha256=corpus.identity))
        new_subject = numeric.document_subject(changed, item.association_id, expected_corpus_sha256=changed.identity)
        self.assertNotEqual(subject.identity, new_subject.identity)
        old = self.observe(subject); new = self.observe(new_subject)
        self.assertNotEqual(old.metadata()['subject_identity'], new.metadata()['subject_identity'])
        self.assertEqual(old.vector_sha256, new.vector_sha256)  # Same supplied numbers don't erase source changes.
        changed_recipe = replace(self.recipe, transform_sha256='e'*64)
        self.assertNotEqual(changed_recipe.identity, self.recipe.identity)
        self.assert_fixed(lambda: numeric.observe(subject, changed_recipe, axis(), expected_recipe_sha256=self.recipe.identity))

    def test_fixture_manifest_gold_split_and_control_precede_numeric_observations(self):
        other = benchmark.build_fixture()
        self.assertEqual(self.fixture, other)
        dev, evaluation = self.fixture.development, self.fixture.evaluation
        self.assertEqual((len(dev.subjects), len(evaluation.subjects), len(dev.gold), len(evaluation.gold)), (6, 6, 4, 6))
        self.assertEqual((sum(row.subjects is None for row in dev.gold), sum(row.subjects is None for row in evaluation.gold)), (1, 1))
        self.assertEqual(sum(row.subjects == () for row in evaluation.gold), 1)
        self.assertFalse(set(row.identity for row in dev.subjects) & set(row.identity for row in evaluation.subjects))
        self.assertFalse(set(item.original_bytes for item in dev.corpus.items) & set(item.original_bytes for item in evaluation.corpus.items))
        self.assertNotEqual(query_set_identity(dev.queries), query_set_identity(evaluation.queries))
        control = self.fixture.foreign_control.items[0]
        matched = next(item for item in evaluation.corpus.items if item.original_bytes == control.original_bytes)
        self.assertEqual(matched.sha256, control.sha256)
        self.assertNotEqual(matched.case_id, control.case_id)
        self.assertEqual(len(evaluation.unexpanded_associations), 1)
        self.assertNotIn(evaluation.unexpanded_associations[0], {item.association_id for item in evaluation.corpus.items})
        print('fixed_fixture_manifest_sha256=' + self.fixture.identity)

    def test_cosine_zero_orthogonal_opposite_and_deterministic_ties(self):
        query = self.observe(self.selected.query_subjects[0])
        subjects = self.selected.subjects[:3]
        docs = tuple(self.observe(subject, values) for subject, values in zip(subjects, (axis(), axis(1), axis(sign=-1.0))))
        ranking = numeric.rank_supplied(query, docs, expected_subjects=subjects, expected_recipe_sha256=self.recipe.identity)
        self.assertEqual(tuple(row.distance for row in ranking.candidates), (0.0, 1.0, 2.0))
        tied = tuple(self.observe(subject) for subject in subjects)
        one = numeric.rank_supplied(query, tied, expected_subjects=subjects, expected_recipe_sha256=self.recipe.identity)
        two = numeric.rank_supplied(query, tuple(reversed(tied)), expected_subjects=tuple(reversed(subjects)), expected_recipe_sha256=self.recipe.identity)
        self.assertEqual(one, two)
        self.assertEqual(tuple(row.subject_identity for row in one.candidates), tuple(sorted(row.identity for row in subjects)))

    def test_foreign_same_bytes_stale_context_and_recipe_refuse_without_trace(self):
        selected = self.fixture.evaluation
        docs, queries = self.split_observations(selected)
        foreign_corpus = self.fixture.foreign_control
        subject = numeric.document_subject(foreign_corpus, foreign_corpus.items[0].association_id,
            expected_corpus_sha256=foreign_corpus.identity)
        foreign = self.observe(subject)
        for supplied in ((foreign,)+docs[1:], (self.observe(docs[0].subject, recipe=replace(self.recipe, transform_sha256='e'*64)),)+docs[1:]):
            with self.assertRaises(numeric.EmbeddingScopeError) as caught: self.evaluate(selected, supplied, queries)
            self.assertIsNone(caught.exception.__context__); self.assertIsNone(caught.exception.__cause__)
            self.assertNotIn(foreign_corpus.case_id, str(caught.exception))
        with self.assertRaises(numeric.EmbeddingScopeError): self.evaluate(self.fixture.development, docs, queries)

    def test_precision_at_two_uses_two_even_with_one_or_no_eligible_results(self):
        identity = 'a'*64
        one = numeric.Ranking('supported', (numeric.Candidate(identity, 0.0),), 1, 1)
        score = benchmark.score_top2(one, (identity,))
        self.assertEqual(score.precision_at_2, Rate(1, 2))
        self.assertEqual(score.recall_at_2, Rate(1, 1))
        empty = numeric.Ranking('supported_empty', (), 0, 0)
        score = benchmark.score_top2(empty, ())
        self.assertEqual(score.precision_at_2, Rate(0, 2)); self.assertIsNone(score.recall_at_2)
        self.assertIsNone(benchmark.score_top2(empty, None))
        self.assertIsNone(benchmark.score_top2(numeric.Ranking('unresolved', (), 1, 0), (identity,)))
        with self.assertRaises(numeric.EmbeddingScopeError): benchmark.score_top2(one, ('b'*64,))

    def test_missing_query_document_and_unknown_gold_remain_distinct(self):
        docs, queries = self.split_observations(self.selected)
        missing_documents = self.evaluate(documents=docs[:-1], queries=queries)
        self.assertEqual(missing_documents.assessed, 0)
        self.assertTrue(all(row.ranking.status == 'unresolved' and row.ranking.candidates == () for row in missing_documents.queries))
        missing_queries = self.evaluate(queries=())
        self.assertTrue(all(row.ranking is None and row.score is None for row in missing_queries.queries))
        full = self.evaluate()
        unknown = next(row for row in full.queries if row.gold_state == 'unknown')
        self.assertEqual(unknown.ranking.status, 'supported'); self.assertIsNone(unknown.score)
        self.assertEqual(full.assessed, 3)

    def test_evaluation_empty_gold_keeps_extras_unexpanded_is_separate(self):
        report = self.evaluate(self.fixture.evaluation)
        self.assertEqual((report.assessed, report.unlabelled, report.unexpanded_members), (5, 1, 1))
        empty = next(row for row in report.queries if row.score is not None and row.score.expected == 0)
        self.assertEqual(empty.score.extra, 2)
        self.assertEqual(empty.score.precision_at_2, Rate(0, 2))
        self.assertIsNone(empty.score.recall_at_2)

    def test_fixed_manifest_duplicates_and_forged_results_fail_closed(self):
        self.assert_fixed(lambda: self.evaluate(expected='0'*64))
        docs, queries = self.split_observations(self.selected)
        self.assert_fixed(lambda: self.evaluate(documents=(docs[0],)*2))
        self.assert_fixed(lambda: self.evaluate(queries=(queries[0],)*2))
        self.assert_fixed(lambda: numeric.admit_observation(replace(docs[0], vector_sha256='0'*64)))
        self.assert_fixed(lambda: numeric.admit_ranking(numeric.Ranking('supported', (), 1, 1)))
        oversized = object.__new__(Snapshot)
        object.__setattr__(oversized, 'case_id', self.selected.corpus.case_id)
        object.__setattr__(oversized, 'items', (self.selected.corpus.items[0],)*9)
        self.assert_fixed(lambda: numeric.document_subject(oversized, self.selected.corpus.items[0].association_id,
            expected_corpus_sha256=self.selected.corpus.identity))

    def test_content_free_bounded_projection_and_reordering(self):
        docs, queries = self.split_observations(self.selected)
        one = self.evaluate(documents=docs, queries=queries)
        two = self.evaluate(documents=tuple(reversed(docs)), queries=tuple(reversed(queries)))
        self.assertEqual(one.metadata_json, two.metadata_json)
        wire = one.metadata_json
        self.assertLess(len(wire.encode('ascii')), 32768)
        for value in (self.selected.corpus.case_id, self.selected.corpus.items[0].association_id,
                benchmark.DOCUMENTS[0][1], benchmark.QUERIES[0][1]): self.assertNotIn(value, wire)
        metadata = json.loads(wire)
        self.assertFalse(metadata['model_executed']); self.assertFalse(metadata['quality_claim'])
        self.assertEqual(metadata['precision_denominator'], 2)
        self.assertEqual(self.observe(self.selected.subjects[0]).metadata()['authority'], 'unverified_supplied_numeric_observation')


if __name__ == '__main__': unittest.main()

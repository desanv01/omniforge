from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from hashlib import sha256
from threading import Barrier
import unittest
from unittest.mock import patch
from uuid import UUID

from infra.investigation import candidate_selection_replay as replay
from infra.investigation import retrieval_tuning as ranking
from packages.contracts.investigation import candidate_acceptance as acceptance, exact_search


INCUMBENT = replay.RetrievalConfig("association", 2)
CANDIDATE = replay.RetrievalConfig("hit_count", 2)
SHALLOW = replay.RetrievalConfig("association", 1)
POLICY = acceptance.AcceptancePolicy(500_000, 500_000, 10, 1, 1, 1)
STORED_DEVELOPMENT_SHA256 = "b08d877a439a62d35cb6d1c8aedb4769824d6af2bc4c85da089dbfaeccd4b54f"
STORED_HOLDOUT_SHA256 = "2c9d565eb2cdce96f8a182164322910fc59949420de068f5074e9734087def69"
STORED_SCORING_SHA256 = "8e60ffedadc5015e05bd0ff6c9a6b605b307eaf29d3794b027c903ff9c6c7581"


def digest(value):
    return sha256(value.encode()).hexdigest()


def fixture_case(number, literal, *, relevant=(2,), repeat=3, status="complete"):
    case = str(UUID(int=number))
    documents = []
    for index, text in enumerate((f"Field guide notes {literal}.", f" {literal}" * repeat), 1):
        body = text.encode()
        documents.append(exact_search.SuppliedEvidence(
            case, str(UUID(int=number + index)), 1, sha256(body).hexdigest(), len(body), body,
        ))
    snapshot = exact_search.Snapshot(case, tuple(documents))
    page = exact_search.search(snapshot, literal, limit=100)
    receipt = ranking.QueryReceipt(digest(literal), case, snapshot.identity,
                                   page.query_fingerprint, status, (ranking.PageReceipt(None, page),))
    query = ranking.apply_ranking(receipt, ranking.INCUMBENT,
                                  expected_variant_sha256=ranking.INCUMBENT.identity).query
    gold = None if relevant is None else tuple(str(UUID(int=number + index)) for index in relevant)
    return replay.ReplayCase(query, gold)


def dataset(split, *cases):
    return replay.ReplayDataset(split, cases)


def evaluation(tuning, held_out, policy=POLICY):
    return replay.EvaluationRun(tuning, held_out, policy, replay.dataset_identity(tuning),
                                replay.dataset_identity(held_out),
                                replay.declare_score_manifest(tuning, held_out, policy).identity)


def select(tuning, candidates=(SHALLOW, CANDIDATE)):
    return replay.select_candidate(tuning, expected_development_sha256=replay.dataset_identity(tuning),
                                   incumbent=INCUMBENT, candidates=candidates)


class CandidateSelectionReplayProof(unittest.TestCase):
    def setUp(self):
        self.evaluator, self.operator = object(), object()
        self.app = replay.ReplayApplication(digest("field-guide-replay"), INCUMBENT,
                                            evaluator=self.evaluator, operator=self.operator)
        self.prior = self.app.revision
        self.tuning = dataset("tuning", fixture_case(100, "fern"), fixture_case(200, "moss"))
        self.held_out = dataset("held_out", fixture_case(300, "papaya"), fixture_case(400, "spruce"))

    def usage(self, run, config, *, elapsed=1, tokens=0, cost=0):
        plan = replay.declare_score_manifest(run.tuning, run.held_out, run.policy)
        rows = tuple(replay.Usage(receipt.identity, elapsed, tokens, cost)
                     for receipt in (*plan.tuning, *plan.held_out))
        return replay.usage_receipt(self.prior, run, config, rows)

    def qualify(self, run=None, *, old=None, new=None, candidates=(CANDIDATE, SHALLOW)):
        run = run or evaluation(self.tuning, self.held_out)
        return self.app.qualify(
            run, evaluator=self.evaluator, expected_revision_sha256=self.prior.identity,
            candidates=candidates, incumbent_usage=old or self.usage(run, INCUMBENT),
            candidate_usage=new or self.usage(run, CANDIDATE),
        )

    def promote(self, qualification, **overrides):
        options = dict(operator=self.operator, expected_revision_sha256=self.prior.identity,
                       expected_qualification_sha256=qualification.identity)
        return self.app.promote(**(options | overrides))

    def apply(self, revision, data):
        return replay.apply_revision(revision, data, expected_revision_sha256=revision.identity,
                                     expected_dataset_sha256=replay.dataset_identity(data))

    def test_actual_selection_qualification_promotion_and_rollback(self):
        run = replay.EvaluationRun(self.tuning, self.held_out, POLICY, STORED_DEVELOPMENT_SHA256,
                                   STORED_HOLDOUT_SHA256, STORED_SCORING_SHA256)
        with patch.object(exact_search, "search", side_effect=AssertionError("no search in selection")), \
             patch("socket.socket", side_effect=AssertionError("no remote work")), \
             patch("builtins.open", side_effect=AssertionError("no dataset access from selection")):
            choice = replay.select_candidate(self.tuning, expected_development_sha256=STORED_DEVELOPMENT_SHA256,
                                             incumbent=INCUMBENT, candidates=(SHALLOW, CANDIDATE))
        self.assertEqual(choice.candidate, CANDIDATE)
        self.assertEqual(choice.candidates_evaluated, 2)
        self.assertEqual(choice, select(replace(self.tuning, cases=self.tuning.cases[::-1]), (CANDIDATE, SHALLOW)))
        qualified = self.qualify(run)
        self.assertEqual(qualified, self.qualify(run))
        self.assertEqual(qualified.decision, "qualified_offline")
        self.assertEqual(qualified.comparison.decision, "eligible_on_supplied_metadata")
        self.assertEqual(qualified.search_space_sha256, choice.candidates_sha256)
        self.assertEqual(self.app.revision, self.prior)
        self.assertNotIn("papaya", repr(qualified))

        for overrides in ({"operator": self.evaluator}, {"operator": object()},
                          {"expected_revision_sha256": digest("stale")},
                          {"expected_qualification_sha256": digest("unreviewed")}):
            with self.assertRaises(replay.ReplayError):
                self.promote(qualified, **overrides)
        promoted = self.promote(qualified)
        self.assertEqual(promoted.revision.configuration, CANDIDATE)
        self.assertEqual(promoted.revision.generation, 1)
        for data in (self.tuning, self.held_out):
            self.assertNotEqual(self.apply(self.prior, data), self.apply(promoted.revision, data))
        with self.assertRaises(replay.ReplayError):
            self.promote(qualified)
        options = dict(operator=self.operator, expected_revision_sha256=promoted.revision.identity,
                       expected_rollback_sha256=promoted.rollback_sha256)
        for overrides in ({"operator": self.evaluator}, {"expected_revision_sha256": self.prior.identity},
                          {"expected_rollback_sha256": digest("other restore receipt")}):
            with self.assertRaises(replay.ReplayError):
                self.app.rollback(**(options | overrides))
        restored = self.app.rollback(**options)
        self.assertEqual(restored.generation, 2)
        self.assertNotEqual(restored.identity, self.prior.identity)
        for data in (self.tuning, self.held_out):
            self.assertEqual(self.apply(restored, data), self.apply(self.prior, data))
        with self.assertRaises(replay.ReplayError):
            self.app.rollback(**(options | {"expected_revision_sha256": restored.identity}))

    def test_ties_regression_unknown_and_unsupported_work_stay_distinct(self):
        no_gain = dataset("tuning", fixture_case(500, "oak", relevant=(1,), repeat=1))
        unknown = dataset("tuning", fixture_case(600, "larch", relevant=None))
        incomplete = dataset("tuning", fixture_case(700, "maple", status="capped"))
        self.assertEqual(select(no_gain).decision, "no_improvement")
        self.assertEqual(select(unknown).decision, "incomparable")
        self.assertEqual(select(incomplete).decision, "incomparable")
        for label, expected in (((1, 2), "no_improvement"), ((1,), "held_out_regression"),
                                (None, "inconclusive")):
            holdout = dataset("held_out", fixture_case(800, "azalea", relevant=label))
            result = self.qualify(evaluation(self.tuning, holdout))
            self.assertEqual(result.decision, expected)
            if label is None:
                self.assertEqual(result.comparison.unknown_labels, 1)
            with self.assertRaises(replay.ReplayError):
                self.promote(result)

    def test_usage_excess_and_missing_measurements_block_promotion(self):
        run = evaluation(self.tuning, self.held_out)
        for usage_kw, decision in (({"elapsed": 11}, "reject_on_supplied_metadata"),
                                   ({"tokens": 2}, "reject_on_supplied_metadata"),
                                   ({"cost": 2}, "reject_on_supplied_metadata"),
                                   ({"elapsed": None}, "inconclusive")):
            result = self.qualify(run, new=self.usage(run, CANDIDATE, **usage_kw))
            self.assertEqual(result.decision, decision)
            with self.assertRaises(replay.ReplayError):
                self.promote(result)

    def test_substitution_of_a_dataset_plan_usage_or_revision_is_refused(self):
        run = evaluation(self.tuning, self.held_out)
        old, new = self.usage(run, INCUMBENT), self.usage(run, CANDIDATE)
        modified = replace(self.held_out, cases=(replace(self.held_out.cases[0], relevant=()), self.held_out.cases[1]))
        for run_change in ({"held_out": modified}, {"policy": replace(POLICY, maximum_elapsed_ms=99)},
                           {"expected_score_manifest_sha256": digest("unknown plan")},
                           {"expected_development_sha256": digest("unknown development")}):
            with self.assertRaises((replay.ReplayError, acceptance.CandidateAcceptanceError)):
                self.qualify(replace(run, **run_change), old=old, new=new)
        for receipt_change in ({"outputs_sha256": digest("wrong output")},
                               {"application_revision_sha256": digest("stale revision")},
                               {"variant_sha256": INCUMBENT.identity}, {"dataset_sha256": digest("different cohort")},
                               {"observations": new.observations[:-1]},
                               {"observations": (new.observations[0],) * len(new.observations)}):
            with self.assertRaises(replay.ReplayError):
                self.qualify(run, old=old, new=replace(new, **receipt_change))
        with self.assertRaises(replay.ReplayError):
            self.app.qualify(run, evaluator=self.operator, expected_revision_sha256=self.prior.identity,
                             candidates=(CANDIDATE,), incumbent_usage=old, candidate_usage=new)

    def test_bounds_and_cross_split_reuse(self):
        too_many = tuple(replay.RetrievalConfig("hit_count", k) for k in range(1, replay.MAX_CANDIDATES + 2))
        for candidates in (too_many, (), (CANDIDATE, CANDIDATE), (INCUMBENT,)):
            with self.assertRaises(replay.ReplayError):
                select(self.tuning, candidates)
        with self.assertRaises(replay.ReplayError):
            select(self.held_out)
        for repeated in (fixture_case(100, "elderberry"), fixture_case(900, "fern")):
            with self.assertRaises(acceptance.CandidateAcceptanceError):
                evaluation(self.tuning, dataset("held_out", repeated))

    def test_concurrent_promotions_with_same_revision_can_only_commit_once(self):
        qualified = self.qualify()
        ready = Barrier(2)

        def try_promote():
            ready.wait(timeout=5)
            try:
                return self.promote(qualified)
            except replay.ReplayError:
                return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(try_promote) for _ in range(2)]
            results = [future.result(timeout=10) for future in futures]
        self.assertEqual(sum(result is not None for result in results), 1)
        self.assertEqual(self.app.revision.generation, 1)

    def test_completed_no_improvement_supersedes_a_staged_qualification(self):
        qualified = self.qualify()
        old = self.app.revision
        result = self.qualify(candidates=(SHALLOW,))
        self.assertEqual(result.decision, "no_improvement")
        self.assertEqual(self.app.revision, old)
        with self.assertRaises(replay.ReplayError):
            self.promote(qualified)

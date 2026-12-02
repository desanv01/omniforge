"""Receipt-only declared observations; no evaluator, provider or content input."""
from dataclasses import FrozenInstanceError, replace
import hashlib
import json
import unittest
from unittest.mock import patch

from packages.contracts.detection.metrics import Label
from packages.contracts.investigation import candidate_acceptance as c


def digest(value): return hashlib.sha256(str(value).encode()).hexdigest()


def receipt(index): return c.CaseQueryReceipt(digest("case" + str(index)), digest("query" + str(index)))


def policy(): return c.AcceptancePolicy(800000, 10000, 1000, 100, 10000, 1)


def plan(count=2, unknown=False):
    entries = tuple(receipt(i) for i in range(count))
    labels = tuple(Label(row.identity, "unknown" if unknown and i == 1 else "positive") for i, row in enumerate(entries))
    return c.declare_acceptance_plan(policy(), tuning=entries[:1], held_out=entries[1:], labels=labels)


def variants(admitted):
    keys = sorted(label.event_id for label in admitted.labels)
    observations = tuple(c.ObservedOutcome(key, True, 900000, 100, 20, 500,
                                          "completed", "not_requested") for key in keys)
    return c.VariantObservations(digest("incumbent"), observations), c.VariantObservations(digest("candidate"), observations)


def compare(admitted, old=None, new=None, rollback=None, expected=None):
    incumbent, candidate = variants(admitted)
    return c.compare_candidate(admitted, expected_plan_sha256=expected or admitted.identity,
        incumbent=old or incumbent, candidate=new or candidate,
        rollback=rollback or c.RollbackReceipt(incumbent.variant_sha256, digest("restore"), True))


class CandidateAcceptanceProof(unittest.TestCase):
    def refusal(self, callback):
        with self.assertRaises(c.CandidateAcceptanceError) as caught: callback()
        self.assertEqual(caught.exception.code, "invalid_candidate_acceptance")
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn("PRIVATE", str(caught.exception))

    def test_eligible_declaration_still_unknown_quality_authority_and_no_deployment(self):
        admitted = plan()
        decision = compare(admitted)
        self.assertEqual(decision.decision, "eligible_on_supplied_metadata")
        self.assertEqual(decision.authority, "unknown")
        self.assertEqual(decision.quality, "unknown_caller_metadata_not_certified")
        self.assertEqual(decision.deployment, "not_authorized")
        self.assertEqual(decision.rollback_readiness, "declared_ready_not_verified")
        for counts in decision.split_counts:
            self.assertEqual(counts.pairs, counts.eligible + counts.rejected + counts.uncertain)
        self.assertLessEqual(len(decision.canonical_json()), c.MAX_REPORT_BYTES)
        with self.assertRaises(FrozenInstanceError): decision.decision = "certified"

    def test_case_query_and_exact_pair_disjointness(self):
        first, second = receipt(1), receipt(2)
        for duplicate in (first, c.CaseQueryReceipt(first.case_sha256, second.query_sha256),
                          c.CaseQueryReceipt(second.case_sha256, first.query_sha256)):
            self.refusal(lambda duplicate=duplicate: c.declare_acceptance_plan(policy(), tuning=(first,),
                held_out=(duplicate,), labels=(Label(first.identity, "positive"), Label(duplicate.identity, "positive"))))

    def test_policy_and_labels_pinned_independently_not_from_variant(self):
        admitted = plan()
        changed_policy = replace(admitted, policy=replace(admitted.policy, minimum_quality_ppm=0))
        self.refusal(lambda: compare(changed_policy, expected=admitted.identity))
        changed_labels = replace(admitted, labels=tuple(Label(row.event_id, "negative") for row in admitted.labels))
        self.refusal(lambda: compare(changed_labels, expected=admitted.identity))
        incumbent, candidate = variants(admitted)
        self.refusal(lambda: c.compare_candidate(admitted, expected_plan_sha256=admitted.identity,
            incumbent=incumbent, candidate={"observations": candidate.observations, "labels": (), "policy_passed": True},
            rollback=c.RollbackReceipt(incumbent.variant_sha256, digest("restore"), True)))

    def test_uncertain_labels_measurements_and_outcomes_cannot_disappear(self):
        admitted = plan(unknown=True)
        decision = compare(admitted)
        self.assertEqual(decision.decision, "inconclusive")
        self.assertEqual(decision.unknown_labels, 1)
        self.assertEqual(sum(row.unknown_metadata_pairs for row in decision.split_counts), 1)
        for field, value in (("quality_ppm", None), ("matched", None), ("supported", False),
                             ("complete", False), ("outcome", "unknown"), ("cancellation", "unknown"),
                             ("tokens", None), ("cost_microunits", None), ("elapsed_ms", None)):
            admitted = plan()
            old, new = variants(admitted)
            altered = replace(new, observations=(replace(new.observations[0], **{field:value}), *new.observations[1:]))
            result = compare(admitted, new=altered)
            self.assertEqual(result.decision, "inconclusive")
            self.assertEqual(sum(row.unknown_metadata_pairs for row in result.split_counts), 1)
        self.refusal(lambda: compare(admitted, new=replace(new, observations=new.observations[:-1])))
        self.refusal(lambda: compare(admitted, new=replace(new, observations=(new.observations[0],) * 2)))

    def test_known_budget_quality_failure_cancel_rejections_keep_unknown_counts(self):
        admitted = plan()
        old, new = variants(admitted)
        for changes in ({"quality_ppm": 799999}, {"quality_ppm": 889999}, {"elapsed_ms": 1001},
                        {"tokens": 101}, {"cost_microunits": 10001}, {"outcome": "failed"},
                        {"outcome": "cancelled", "cancellation": "settled"},
                        {"cancellation": "unresolved"}, {"matched": False}):
            altered = replace(new, observations=(replace(new.observations[0], **changes), *new.observations[1:]))
            self.assertEqual(compare(admitted, new=altered).decision, "reject_on_supplied_metadata")
        altered = replace(new, observations=(replace(new.observations[0], outcome="failed", quality_ppm=None), *new.observations[1:]))
        result = compare(admitted, new=altered)
        self.assertEqual(result.decision, "reject_on_supplied_metadata")
        self.assertEqual(sum(row.rejected for row in result.split_counts), 1)
        self.assertEqual(sum(row.unknown_metadata_pairs for row in result.split_counts), 1)

    def test_exact_threshold_boundaries_and_rollback_identity(self):
        admitted = plan()
        old, new = variants(admitted)
        boundary = replace(new, observations=tuple(replace(row, quality_ppm=890000, elapsed_ms=1000,
                                                         tokens=100, cost_microunits=10000) for row in new.observations))
        self.assertEqual(compare(admitted, new=boundary).decision, "eligible_on_supplied_metadata")
        for ready in (False, None):
            rollback = c.RollbackReceipt(old.variant_sha256, digest("restore"), ready)
            self.assertEqual(compare(admitted, rollback=rollback).decision, "inconclusive")
        self.refusal(lambda: compare(admitted, rollback=c.RollbackReceipt(digest("other"), digest("restore"), True)))
        self.refusal(lambda: compare(admitted, new=replace(new, variant_sha256=old.variant_sha256)))
        short = replace(admitted, policy=replace(admitted.policy, minimum_held_out_pairs=2))
        self.assertEqual(compare(short).decision, "inconclusive")

    def test_deterministic_identity_output_and_exact_pair_and_report_bounds(self):
        admitted = plan(c.MAX_PAIRS)
        self.assertEqual(sum(row.pairs for row in compare(admitted).split_counts), c.MAX_PAIRS)
        self.refusal(lambda: plan(c.MAX_PAIRS + 1))
        admitted = plan(5)
        old, new = variants(admitted)
        reordered = c.declare_acceptance_plan(admitted.policy, tuning=admitted.tuning,
            held_out=admitted.held_out[::-1], labels=admitted.labels[::-1])
        result = compare(admitted)
        reordered_result = compare(reordered, old=replace(old, observations=old.observations[::-1]),
                                   new=replace(new, observations=new.observations[::-1]))
        self.assertEqual(result.canonical_json(), reordered_result.canonical_json())
        size = len(result.canonical_json())
        with patch.object(c, "MAX_REPORT_BYTES", size): self.assertEqual(compare(admitted), result)
        with patch.object(c, "MAX_REPORT_BYTES", size - 1): self.refusal(lambda: compare(admitted))
        body = json.loads(result.canonical_json())
        self.assertNotIn("observations", body)
        self.assertNotIn("labels", body)

    def test_forged_uninitialized_types_and_context_fail_fixed_without_hooks(self):
        admitted = plan()
        self.refusal(lambda: compare(admitted, expected=digest("wrong-plan")))
        self.refusal(lambda: c.declare_acceptance_plan(object.__new__(c.AcceptancePolicy),
            tuning=admitted.tuning, held_out=admitted.held_out, labels=admitted.labels))
        for value in (True, -1, 1000001, "PRIVATE_SCORE"):
            self.refusal(lambda value=value: compare(replace(admitted,
                policy=replace(admitted.policy, minimum_quality_ppm=value))))
        old, new = variants(admitted)
        self.refusal(lambda: compare(admitted, new=replace(new,
            observations=(replace(new.observations[0], tokens=True), *new.observations[1:]))))
        callbacks = []
        class Collision:
            def __hash__(self): return hash("event_id")
            def __eq__(self, other):
                callbacks.append(True)
                raise ValueError("PRIVATE_LABEL")
        forged = Label(admitted.labels[0].event_id, "positive")
        object.__setattr__(forged, "__dict__", {Collision(): forged.event_id, "value": "positive"})
        self.refusal(lambda: c.declare_acceptance_plan(admitted.policy, tuning=admitted.tuning,
            held_out=admitted.held_out, labels=(forged, *admitted.labels[1:])))
        self.assertEqual(callbacks, [])


if __name__ == "__main__":
    unittest.main()

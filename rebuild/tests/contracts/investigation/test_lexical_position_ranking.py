"""Pinned synthetic benchmark for the opt-in positional candidate."""

from dataclasses import replace
from hashlib import sha256
import json
import unittest
from unittest.mock import patch
from uuid import UUID

from infra.investigation import lexical_position_ranking as lexical, retrieval_tuning as tuning
from packages.contracts.detection.metrics import Label
from packages.contracts.investigation import candidate_acceptance as acceptance, exact_search


# Search receipts depend on these inputs alone. Gold and policy are below.
SEARCH_INPUTS = (
    ("dev", 100, "pebble", (b"Glossary note on pebble", b"pebble sample captured")),
    ("gain", 200, "fern", (b"Footnote mentions fern twice: fern", b"fern sample verified")),
    ("regression", 300, "elm", (b"Recorded observation: elm sample verified", b"elm is only the heading")),
    ("tie", 400, "ash", (b"ash sample verified", b"ash is only a heading")),
    ("unknown", 500, "birch", (b"Index entry for birch", b"birch record remains undetermined")),
    ("empty", 600, "spruce", (b"Only cedar is present", b"Caption only")),
    ("miss", 700, "maple", (b"Glossary mentions maple", b"The tested tree was verified by sample")),
)

# One-based association index for independently declared relevant documents.
# None represents missing gold. Empty tuple is an assessed empty judgment.
GOLD = {
    "dev": (2,), "gain": (2,), "regression": (1,), "tie": (1,),
    "unknown": None, "empty": (), "miss": (2,),
}
POLICY = acceptance.AcceptancePolicy(0, 0, 10, 1, 1, 5)
PINS = {
    "variant": "5fbaf6cbb3a157a795b7e8d47bc05e4617874c96af27176322798cc115be2cc9",
    "search": "f64b7cdeb30541f0326e7a69e2e619ef5cc28d9b48106cdbb92b97144b0a1d60",
    "gold": "4d3436ab1345f5384cd0be10ce20286c5ed42625dce843ead1b8b8fa2424426d",
    "plan": "c971bfddae4e56fa97a59e5d420588efa13ad89f5ce9188db232b23520e94bb0",
}


def digest(value):
    return sha256(value if type(value) is bytes else value.encode("ascii")).hexdigest()


def association(number, index):
    return str(UUID(int=number + index))


def literal_receipt(name, number, literal, documents):
    case = str(UUID(int=number))
    items = tuple(exact_search.SuppliedEvidence(
        case, association(number, index), 1, digest(body), len(body), body,
    ) for index, body in enumerate(documents, 1))
    snapshot = exact_search.Snapshot(case, items)
    page = exact_search.search(snapshot, literal, limit=100)
    return tuning.QueryReceipt(digest(name), case, snapshot.identity, page.query_fingerprint,
                               "complete", (tuning.PageReceipt(None, page),))


def reference(receipt):
    return tuning.apply_ranking(receipt, tuning.HIT_COUNT, expected_variant_sha256=tuning.HIT_COUNT.identity)


def apply_rank(receipt, expected=None, variant=None):
    return lexical.apply_lexical_position(
        receipt, expected_reference_sha256=reference(receipt).identity if expected is None else expected,
        expected_variant_sha256=lexical.VARIANT_SHA256 if variant is None else variant,
    )


def declare_benchmark():
    cases = tuple((name, number, literal_receipt(name, number, literal, documents))
                  for name, number, literal, documents in SEARCH_INPUTS)
    references = tuple(reference(query) for _, _, query in cases)
    search_pin = digest(json.dumps([item.identity for item in references], separators=(",", ":")))
    receipts = tuple(acceptance.CaseQueryReceipt(digest(query.case_id), query.query_fingerprint)
                     for _, _, query in cases)
    labels = tuple(Label(receipt.identity, "unknown" if GOLD[name] is None else
                         "positive" if GOLD[name] else "negative")
                   for receipt, (name, _, _) in zip(receipts, cases))
    plan = acceptance.declare_acceptance_plan(POLICY, tuning=receipts[:1], held_out=receipts[1:], labels=labels)
    return cases, references, search_pin, receipts, plan


def assess(order, *, name, number, receipt):
    gold = GOLD[name]
    if gold is None:
        quality, matched = None, None
    elif not gold:
        quality, matched = (0 if order else 1_000_000), bool(order)
    else:
        relevant = {association(number, index) for index in gold}
        quality = next((1_000_000 // rank for rank, key in enumerate(order, 1) if key in relevant), 0)
        matched = quality > 0
    # Fixture usage is explicitly supplied proxy data for the existing comparator.
    return acceptance.ObservedOutcome(receipt.identity, matched, quality, 1, 0, 0, "completed", "not_requested")


class LexicalPositionRankingTests(unittest.TestCase):
    def test_pinned_benchmark_reports_gains_regression_ties_miss_and_unknown(self):
        cases, references, search_pin, receipts, plan = declare_benchmark()
        gold_pin = digest(json.dumps(GOLD, sort_keys=True, separators=(",", ":")))
        self.assertEqual({"variant": lexical.VARIANT_SHA256, "search": search_pin,
                          "gold": gold_pin, "plan": plan.identity}, PINS)
        old, new, outcomes = [], [], []
        visits = keys = 0
        for (name, number, query), baseline, receipt in zip(cases, references, receipts):
            with patch.object(exact_search, "search", side_effect=AssertionError("no new search")), \
                 patch("socket.socket", side_effect=AssertionError("no network")), \
                 patch("builtins.open", side_effect=AssertionError("no external inputs")):
                result = apply_rank(query, expected=baseline.identity)
            self.assertEqual(result.reference, baseline)
            self.assertEqual(result.source_coverage, "supplied_snapshot_only")
            self.assertCountEqual(result.ranked_associations, baseline.ranked_associations)
            self.assertEqual(result.reference.query.matches, query.pages[0].page.matches)
            left = assess(baseline.ranked_associations, name=name, number=number, receipt=receipt)
            right = assess(result.ranked_associations, name=name, number=number, receipt=receipt)
            outcomes.append((name, left.quality_ppm, right.quality_ppm))
            old.append(left)
            new.append(right)
            visits += result.additional_match_visits
            keys += result.sort_keys
        self.assertEqual(outcomes, [
            ("dev", 500_000, 1_000_000), ("gain", 500_000, 1_000_000),
            ("regression", 1_000_000, 500_000), ("tie", 1_000_000, 1_000_000),
            ("unknown", None, None), ("empty", 1_000_000, 1_000_000), ("miss", 0, 0),
        ])
        self.assertEqual((visits, keys), (11, 10))
        reapplied = tuple(reference(query).identity for _, _, query in cases)
        self.assertEqual(reapplied, tuple(item.identity for item in references))
        restore_pin = digest(json.dumps(["fixture-incumbent-reapplication-v1", reapplied], separators=(",", ":")))
        result = acceptance.compare_candidate(
            plan, expected_plan_sha256=PINS["plan"],
            incumbent=acceptance.VariantObservations(tuning.HIT_COUNT.identity, tuple(old)),
            candidate=acceptance.VariantObservations(PINS["variant"], tuple(new)),
            rollback=acceptance.RollbackReceipt(tuning.HIT_COUNT.identity, restore_pin, True),
        )
        self.assertEqual(result.decision, "reject_on_supplied_metadata")
        self.assertEqual(result.unknown_labels, 1)
        self.assertEqual(result.deployment, "not_authorized")
        reasons = {row.reason for row in result.reason_counts}
        self.assertTrue({"candidate_quality_regression", "candidate_label_disagreement"} <= reasons)

    def test_equal_positions_preserve_shipped_hit_count_order(self):
        query = literal_receipt("equal", 800, "quartz", (b"quartz", b"quartz quartz"))
        result = apply_rank(query)
        self.assertEqual(result.ranked_associations, (association(800, 2), association(800, 1)))
        self.assertEqual(result.identity, apply_rank(result.reference.query).identity)
        self.assertNotIn("quartz", repr(result))

    def test_incomplete_receipts_preserve_status_order_and_prefix(self):
        complete = reference(literal_receipt(*SEARCH_INPUTS[0])).query
        for status in ("capped", "unsupported", "unknown"):
            with self.subTest(status=status):
                query = replace(complete, status=status, total_matches=3 if status == "capped" else None)
                result = apply_rank(query)
                self.assertEqual(result.status, status)
                self.assertEqual(result.reference.query.matches, query.matches)
                self.assertEqual(result.ranked_associations, result.reference.ranked_associations)
                self.assertEqual((result.additional_match_visits, result.sort_keys), (0, 0))

    def test_foreign_and_malformed_pins_and_unadmitted_ranges_refuse(self):
        query = literal_receipt(*SEARCH_INPUTS[0])
        other = literal_receipt(*SEARCH_INPUTS[1])
        baseline = reference(query)
        for expected, variant in ((reference(other).identity, lexical.VARIANT_SHA256),
                                  (True, lexical.VARIANT_SHA256), (baseline.identity, "0" * 64)):
            with self.assertRaises(lexical.LexicalRankingError):
                apply_rank(query, expected=expected, variant=variant)
        match = replace(baseline.query.matches[0], start=True)
        malformed = replace(baseline.query, matches=(match, *baseline.query.matches[1:]))
        with self.assertRaises(lexical.LexicalRankingError) as caught:
            apply_rank(malformed, expected=baseline.identity)
        self.assertIsNone(caught.exception.__context__)

    def test_shipped_range_cap_remains_in_force(self):
        case, literal = str(UUID(int=900)), "ruby"
        body = b"ruby " * (tuning.MAX_MATCHES_PER_QUERY + 1)
        item = exact_search.SuppliedEvidence(case, association(900, 1), 1, digest(body), len(body), body)
        snapshot = exact_search.Snapshot(case, (item,))
        page = exact_search.search(snapshot, literal, limit=100)
        tail = exact_search.search(snapshot, literal, limit=100, cursor=page.next_cursor)
        query = tuning.QueryReceipt(digest("oversized"), case, snapshot.identity, page.query_fingerprint,
                                   "complete", (tuning.PageReceipt(None, page), tuning.PageReceipt(page.next_cursor, tail)))
        with self.assertRaises(lexical.LexicalRankingError):
            apply_rank(query, expected="0" * 64)

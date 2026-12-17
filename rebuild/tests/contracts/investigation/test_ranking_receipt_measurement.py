"""Synthetic prior receipts and a separately supplied holdout panel."""

from dataclasses import replace
from hashlib import sha256
import unittest
from unittest.mock import patch
from uuid import UUID

from infra.investigation import ranking_receipt_measurement as measurement, retrieval_tuning as tuning
from packages.contracts.investigation import exact_search


def identity(number):
    return str(UUID(int=number))


def detached(number, literal, contents, *, status="complete"):
    case = identity(number)
    members = tuple(exact_search.SuppliedEvidence(
        case, identity(number + index), 1, sha256(body).hexdigest(), len(body), body,
    ) for index, body in enumerate(contents, 1))
    snapshot = exact_search.Snapshot(case, members)
    page = exact_search.search(snapshot, literal, limit=100)
    receipt = tuning.QueryReceipt(sha256(literal.encode()).hexdigest(), case, snapshot.identity,
                                 page.query_fingerprint, "complete", (tuning.PageReceipt(None, page),))
    prior = prior_rank(receipt).query
    return prior if status == "complete" else replace(prior, status=status, total_matches=prior.total_matches + 1)


def prior_rank(query):
    return tuning.apply_ranking(query, tuning.INCUMBENT, expected_variant_sha256=tuning.INCUMBENT.identity)


def fixture():
    queries = (
        detached(100, "cider", (b"cider note", b"cider cider sample", b"cider entry", b"sample verified")),
        detached(200, "maple", (b"maple note", b"maple maple sample"), status="capped"),
        detached(300, "pebble", (b"no matching word",)),
        detached(400, "birch", (b"birch sample",)),
    )
    return tuple(measurement.PinnedQuery(query, prior_rank(query).identity) for query in queries)


def labels(inputs):
    # Authored separately from receipt generation. Association 104 is an assessed
    # relevant source document absent from both results. Association 103 is unjudged.
    label = measurement.DocumentLabel
    panels = ((label(identity(101), "negative"), label(identity(102), "positive"),
               label(identity(103), "unknown"), label(identity(104), "positive")),
              (label(identity(202), "positive"),), (), None)
    return tuple(measurement.HoldoutCase(row.baseline_sha256, panel) for row, panel in zip(inputs, panels))


COHORT_PIN = "36d4bf1a73d15d027614cdf9c755fd65ecf310fa7b9d7b34f7f51b5ae89933c3"
HOLDOUT_PIN = "9cc1d1c81ff8238a1f7ea98ba081ca218e9fb0e3bc3bec58d8d92a45be1b5fa3"
REPLAY_PIN = "e8325a729d50dbb9c5f091fc8b09816d907e705cdcd3510cf23c5d13225c232d"


def measure(inputs, pin=COHORT_PIN):
    return measurement.measure_replay(inputs, expected_cohort_sha256=pin)


def evaluate(output, cases, replay_pin=REPLAY_PIN, holdout_pin=HOLDOUT_PIN):
    return measurement.evaluate_holdout(output, expected_replay_sha256=replay_pin,
                                        cases=cases, expected_holdout_sha256=holdout_pin)


class RankingReceiptMeasurementTests(unittest.TestCase):
    def setUp(self):
        self.inputs = fixture()

    def test_replays_exact_receipts_and_measures_actual_shipped_calls(self):
        self.assertEqual(measurement.cohort_identity(tuple(item.baseline_sha256 for item in self.inputs)), COHORT_PIN)
        with patch.object(tuning, "apply_ranking", wraps=tuning.apply_ranking) as apply, \
             patch.object(exact_search, "search", side_effect=AssertionError("receipt replay only")), \
             patch("builtins.open", side_effect=AssertionError("no files")), \
             patch("socket.socket", side_effect=AssertionError("no network")):
            result = measure(self.inputs)
        variants = [call.args[1] for call in apply.call_args_list]
        self.assertEqual(variants, [tuning.INCUMBENT] * 4 + [tuning.HIT_COUNT] * 4)
        self.assertEqual((result.baseline_calls, result.candidate_calls, result.candidate_input_ranges), (4, 4, 8))
        self.assertEqual(result.output.identity, REPLAY_PIN)
        self.assertEqual(result.output.source_coverage, "supplied_snapshot_only")
        self.assertTrue(all(sample.baseline_ns >= 0 and sample.candidate_ns >= 0 for sample in result.samples))
        for row in result.output.rows:
            query = next(item.query for item in self.inputs if item.baseline_sha256 == row.baseline_sha256)
            candidate = tuning.apply_ranking(query, tuning.HIT_COUNT, expected_variant_sha256=tuning.HIT_COUNT.identity)
            self.assertEqual((row.candidate_sha256, row.candidate), (candidate.identity, candidate.ranked_associations))
        reversed_result = measure(self.inputs[::-1])
        self.assertEqual(result.output, reversed_result.output)

    def test_deltas_use_measured_samples_and_keep_missing_time_unknown(self):
        count = len(self.inputs)
        samples = (10, 20, 40, 30, 100, 100, 101, 102, 200, 230, 240, 250, 260, 290, 300, 300)
        with patch.object(measurement, "perf_counter_ns", side_effect=samples) as clock:
            result = measure(self.inputs)
        self.assertEqual(clock.call_count, 4 * count)
        self.assertEqual(tuple(sample.delta_ns for sample in result.samples), (20, None, 30, -1))
        self.assertEqual(result.output.identity, REPLAY_PIN)
        self.assertNotEqual(result.timing_sha256, measure(self.inputs).timing_sha256)

    def test_holdout_port_preserves_every_label_and_incomplete_outcome(self):
        output = measure(self.inputs).output
        panel = labels(self.inputs)
        self.assertEqual(measurement.holdout_identity(panel), HOLDOUT_PIN)
        with patch.object(tuning, "apply_ranking", side_effect=AssertionError("no ranker in evaluator")):
            report = evaluate(output, panel[::-1])
        rows = {row.baseline_sha256: row for row in report.cases}
        projections = rows[self.inputs[0].baseline_sha256].labels
        self.assertEqual([(item.association_id, item.label, item.baseline_rank, item.candidate_rank, item.outcome)
                          for item in projections], [
            (identity(101), "negative", 1, 2, "improved"), (identity(102), "positive", 2, 1, "improved"),
            (identity(103), "unknown", 3, 3, "unknown"), (identity(104), "positive", None, None, "unchanged"),
        ])
        capped = rows[self.inputs[1].baseline_sha256]
        self.assertEqual(capped.receipt_status, "capped")
        self.assertEqual((capped.labels[0].baseline_rank, capped.labels[0].outcome), (None, "unknown"))
        self.assertEqual(rows[self.inputs[2].baseline_sha256].labels, ())
        self.assertIsNone(rows[self.inputs[3].baseline_sha256].labels)
        self.assertEqual(report.identity, evaluate(output, panel).identity)

        reversed_judgment = measurement.DocumentLabel(identity(101), "positive")
        alternate = (replace(panel[0], labels=(reversed_judgment,)), *panel[1:])
        rescored = evaluate(output, alternate, holdout_pin=measurement.holdout_identity(alternate))
        changed = next(row for row in rescored.cases if row.baseline_sha256 == self.inputs[0].baseline_sha256)
        self.assertEqual(changed.labels[0].outcome, "regressed")

    def test_wrong_pins_refuse_before_any_candidate_work(self):
        changed = replace(self.inputs[0], query=replace(self.inputs[0].query, status="unknown"))
        with patch.object(tuning, "apply_ranking", wraps=tuning.apply_ranking) as apply:
            with self.assertRaises(measurement.MeasurementError):
                measure(self.inputs, "0" * 64)
            apply.assert_not_called()
            with self.assertRaises(measurement.MeasurementError):
                measure((changed, *self.inputs[1:]))
            self.assertTrue(apply.call_count)
            self.assertTrue(all(call.args[1] == tuning.INCUMBENT for call in apply.call_args_list))

    def test_holdout_pin_and_exact_membership_prevent_substitution(self):
        output = measure(self.inputs).output
        panel = labels(self.inputs)
        changed = replace(panel[0], labels=panel[0].labels[:-1])
        for rows, pin in (((changed, *panel[1:]), HOLDOUT_PIN), (panel[:-1], measurement.holdout_identity(panel[:-1])),
                          ((panel[0], *panel), HOLDOUT_PIN)):
            with self.assertRaises(measurement.MeasurementError):
                evaluate(output, rows, holdout_pin=pin)
        wrong_output = replace(output, rows=tuple(replace(row, candidate_sha256="0" * 64) for row in output.rows))
        with self.assertRaises(measurement.MeasurementError):
            evaluate(wrong_output, panel)

    def test_limits_and_duplicate_receipt_identity_refuse(self):
        query = self.inputs[0].query
        duplicate = replace(query, query_fingerprint="f" * 64)
        inputs = (self.inputs[0], measurement.PinnedQuery(duplicate, prior_rank(duplicate).identity))
        with self.assertRaises(measurement.MeasurementError):
            measure(inputs, measurement.cohort_identity(tuple(row.baseline_sha256 for row in inputs)))
        oversize = (self.inputs[0],) * (tuning.MAX_QUERIES + 1)
        with self.assertRaises(measurement.MeasurementError):
            measure(oversize)
        duplicate_labels = (measurement.DocumentLabel(identity(101), "positive"),) * 2
        with self.assertRaises(measurement.MeasurementError):
            measurement.holdout_identity((measurement.HoldoutCase(self.inputs[0].baseline_sha256, duplicate_labels),))

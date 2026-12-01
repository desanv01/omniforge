"""Only synthetic whole-window inputs, with the real published evaluator."""
import base64
from dataclasses import FrozenInstanceError, asdict
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from infra.detection import auth_correlation_benchmark as bench
from packages.contracts.detection import metrics


def raw(count=5, *, complete=True, extra=None):
    events = []
    for index in range(count):
        body = {'kind': 'login', 'outcome': 'failure', 'subject_key': 'subject-' + 'a' * 64}
        events.append({'schema_version': 1, 'source_id': bench.detector.SOURCE,
                       'mapping_version': bench.detector.MAPPING, 'event_id': f'synthetic-{index}',
                       'event_timestamp': f'2026-12-01T00:00:{index:02d}Z',
                       'ingest_timestamp': '2026-12-01T01:00:00Z',
                       'original_base64': base64.b64encode(json.dumps(body).encode()).decode()})
    if extra is not None:
        events.append(extra)
    return json.dumps({'schema_version': 1, 'source_id': bench.detector.SOURCE,
                       'mapping_version': bench.detector.MAPPING,
                       'window': {'start': '2026-12-01T00:00:00Z', 'end': '2026-12-01T01:00:00Z'},
                       'batch_complete': complete,
                       'batch_ndjson': '\n'.join(json.dumps(item) for item in events) + '\n'}).encode()


def run(tuning=(), held_out=(), tuning_labels=(), held_out_labels=()):
    return bench.benchmark(version='synthetic-v1', tuning=tuning, held_out=held_out,
                           tuning_labels=tuning_labels, held_out_labels=held_out_labels)


class BenchmarkTests(unittest.TestCase):
    def test_actual_detector_scenario_confusion_counts_and_published_rates(self):
        scenarios = tuple(bench.Scenario(name, raw(count)) for name, count in
                          [('tp', 5), ('fp', 5), ('tn', 4), ('fn', 4)])
        labels = tuple(metrics.Label(name, value) for name, value in
                       [('tp', 'positive'), ('fp', 'negative'), ('tn', 'negative'), ('fn', 'positive')])
        result = run(scenarios, tuning_labels=labels)
        evaluation = result.tuning.evaluation
        self.assertEqual((evaluation.tp, evaluation.fp, evaluation.tn, evaluation.fn), (1, 1, 1, 1))
        self.assertEqual((evaluation.precision, evaluation.recall, evaluation.fpr), (.5, .5, .5))
        self.assertEqual(evaluation.coverage.total, 4)  # 18 login rows are four scenarios.
        self.assertEqual(evaluation.coverage.evaluated, 4)
        self.assertIsNone(result.held_out.evaluation.precision)
        self.assertEqual(result, run(tuple(reversed(scenarios)), tuning_labels=tuple(reversed(labels))))
        self.assertEqual(len(result.digest), 64)

    def test_unresolved_witness_incomplete_malformed_and_unknown_excluded(self):
        scenarios = (bench.Scenario('partial', raw(complete=False)),
                     bench.Scenario('witness-malformed', raw(extra={'unsupported': 'PRIVATE'})),
                     bench.Scenario('refused', b'PRIVATE invalid JSON'),
                     bench.Scenario('unknown', raw()))
        result = run(held_out=scenarios, held_out_labels=tuple(
            metrics.Label(item.scenario_id, 'positive') for item in scenarios[:3]))
        evaluation = result.held_out.evaluation
        self.assertEqual((evaluation.tp, evaluation.fn, evaluation.coverage.evaluated), (0, 0, 0))
        self.assertEqual(evaluation.coverage.incomplete, 3)
        self.assertEqual(evaluation.coverage.unknown_labels, 1)
        self.assertEqual({item.scenario_id: item.disposition for item in result.held_out.receipts},
                         {'partial': 'unresolved', 'witness-malformed': 'unresolved',
                          'refused': 'refused', 'unknown': 'positive'})
        self.assertNotIn('PRIVATE', json.dumps(asdict(result)))

    def test_input_and_exact_evaluator_receipt_hashes_and_no_label_leak(self):
        supplied = raw()
        scenario = bench.Scenario('one', supplied)
        actual = bench.detector.report
        calls = []
        def observe(value):
            calls.append(value)
            self.assertIs(value, supplied)
            return actual(value)
        with patch.object(bench.detector, 'report', side_effect=observe):
            positive = run((scenario,), tuning_labels=(metrics.Label('one', 'positive'),))
            negative = run((scenario,), tuning_labels=(metrics.Label('one', 'negative'),))
        self.assertEqual(calls, [supplied, supplied])
        receipt = positive.tuning.receipts[0]
        self.assertEqual(receipt.input_sha256, sha256(supplied).hexdigest())
        self.assertEqual(receipt.evaluator_sha256, sha256(actual(supplied)).hexdigest())
        self.assertEqual(positive.tuning.receipts, negative.tuning.receipts)
        self.assertNotEqual(positive.digest, negative.digest)
        with self.assertRaises(FrozenInstanceError):
            receipt.disposition = 'negative'
        output = json.dumps(asdict(positive))
        for forbidden in ('subject-', 'original_base64', 'batch_ndjson', 'synthetic-0'):
            self.assertNotIn(forbidden, output)

    def test_invalid_supervision_and_split_overlap_refuse_before_detector(self):
        one = bench.Scenario('same', raw())
        cases = [dict(tuning=(one, one)), dict(tuning=(one,), held_out=(one,)),
                 dict(tuning=(one,), tuning_labels=(metrics.Label('foreign', 'positive'),)),
                 dict(tuning=(one,), tuning_labels=(metrics.Label('same', 'positive'),) * 2),
                 dict(tuning=[one]), dict(tuning=(bench.Scenario('bad\ud800', raw()),)),
                 dict(tuning=(bench.Scenario('bad', bytearray(raw())),)),
                 dict(tuning_labels=('positive',))]
        with patch.object(bench.detector, 'report', side_effect=AssertionError('must not run')):
            for case in cases:
                with self.subTest(case=list(case)):
                    with self.assertRaisesRegex(bench.BenchmarkError, '^benchmark_invalid_input$'):
                        run(**case)

    def test_cross_split_raw_overlap_refused_before_any_evaluation(self):
        supplied = raw()
        with patch.object(bench.detector, 'report', wraps=bench.detector.report) as evaluator:
            with self.assertRaisesRegex(bench.BenchmarkError, '^benchmark_invalid_input$'):
                run((bench.Scenario('tuning-id', supplied),),
                    (bench.Scenario('different-held-id', bytes(bytearray(supplied))),))
            self.assertEqual(evaluator.call_count, 0)
        # Raw repeats within a split remain independent supplied scenario records.
        result = run((bench.Scenario('first', supplied), bench.Scenario('second', supplied)),
                     tuning_labels=(metrics.Label('first', 'positive'), metrics.Label('second', 'positive')))
        self.assertEqual(result.tuning.evaluation.tp, 2)
        self.assertEqual(result.tuning.evaluation.coverage.total, 2)

    def test_missing_exact_object_fields_have_fixed_refusal(self):
        for kind, fields in ((bench.Scenario, ()),
                             (bench.Scenario, (('scenario_id', 'id'),)),
                             (bench.Scenario, (('raw', raw()),)),
                             (metrics.Label, ()),
                             (metrics.Label, (('event_id', 'id'),)),
                             (metrics.Label, (('value', 'positive'),))):
            supplied = object.__new__(kind)
            for name, value in fields:
                object.__setattr__(supplied, name, value)
            args = (dict(tuning=(supplied,)) if kind is bench.Scenario else
                    dict(tuning=(bench.Scenario('id', raw()),), tuning_labels=(supplied,)))
            with patch.object(bench.detector, 'report', wraps=bench.detector.report) as evaluator:
                with self.assertRaisesRegex(bench.BenchmarkError, '^benchmark_invalid_input$'):
                    run(**args)
                self.assertEqual(evaluator.call_count, 0)

    def test_bounds_and_unknown_label_explicit(self):
        with self.assertRaises(bench.BenchmarkError):
            run(tuple(bench.Scenario(f'id-{i}', b'x') for i in range(65)))
        with self.assertRaises(bench.BenchmarkError):
            run((bench.Scenario('large', bytes(bench.MAX_SCENARIO_BYTES + 1)),))
        with self.assertRaises(bench.BenchmarkError):
            run(tuple(bench.Scenario(f'id-{i}', bytes(bench.MAX_SCENARIO_BYTES)) for i in range(9)))
        result = run((bench.Scenario('unknown', raw(4)),),
                     tuning_labels=(metrics.Label('unknown', 'unknown'),))
        self.assertEqual(result.tuning.evaluation.coverage.evaluated, 0)
        self.assertEqual(result.tuning.evaluation.coverage.unknown_labels, 1)


if __name__ == '__main__':
    unittest.main()

"""Invented rule data and inert numeric log rows only."""
from dataclasses import replace, FrozenInstanceError
import json
import unittest
from unittest.mock import patch
from packages.contracts.detection import rule_compile_preview as c

ID = '12345678-1234-4234-8234-123456789abc'
MAPPING = c.Mapping('mapping-v1', tuple(c.FIELDS.items()))


def rule(**changes):
    value = dict(title='Synthetic numeric equality', id=ID,
                 logsource=dict(product='windows', category='process_creation'),
                 detection=dict(selection=dict(ProcessId=42), condition='selection'))
    value.update(changes)
    return c.revisions.RuleRevision(ID, 'v1', c.revisions.FORMAT, json.dumps(value).encode(), c.revisions.OWNERSHIP)


def compile(value=None, mapping=MAPPING, **changes):
    value = rule() if value is None else value
    args = dict(mapping=mapping, expected_rule_identity=value.identity, expected_mapping_sha256=c.mapping_digest(mapping))
    args.update(changes)
    return c.compile_preview(value, **args)


def evaluate(rows=(), **changes):
    args = dict(rows=rows, batch_complete=True, fixture_id='synthetic', fixture_revision='v1')
    args.update(changes)
    return c.evaluate(compile(), **args)


class CompileTests(unittest.TestCase):
    def refuses(self, operation, code=None):
        with self.assertRaises(c.CompileError) as caught:
            operation()
        self.assertIsNone(caught.exception.__context__)
        self.assertIn(caught.exception.code, c.CODES)
        if code:
            self.assertEqual(caught.exception.code, code)

    def test_inert_predicate_exact_pins_and_numeric_evaluation(self):
        compiled = compile()
        self.assertEqual(compiled.predicates, (c.Predicate('process_id', 42),))
        self.assertEqual(compiled.rule_identity, rule().identity)
        self.assertEqual(compiled.source_sha256, rule().source_sha256)
        rows = ({'row_id': 'one', 'fields': {'event_id': 1, 'process_id': 42}},
                {'row_id': 'two', 'fields': {'event_id': 1, 'process_id': 43}})
        result = evaluate(rows)
        self.assertEqual((len(result.matches), len(result.nonmatches), result.unknown), (1, 1, ()))
        self.assertEqual(result, evaluate(rows[::-1]))
        self.assertEqual(result.observation.level, 'offline_match')
        self.assertEqual(result.observation.actual_alert, 'not_established')
        self.assertEqual(result.observation.deployed_rule, 'not_established')
        with self.assertRaises(FrozenInstanceError):
            compiled.predicates[0].equals = 9

    def test_unknown_missing_wrong_profile_and_incomplete_witness(self):
        row = {'row_id': 'unknown', 'fields': {'event_id': 1}}
        self.assertEqual(len(evaluate((row,)).unknown), 1)
        self.assertEqual(evaluate((row,)).observation.disposition, 'unknown')
        witness = {'row_id': 'match', 'fields': {'event_id': 1, 'process_id': 42}}
        self.assertEqual(evaluate((witness,), batch_complete=False).observation.disposition, 'unknown')
        self.assertEqual(evaluate().observation.disposition, 'empty_supplied_result')
        self.assertEqual(evaluate((dict(witness, fields={'event_id': 2, 'process_id': 42}),)).observation.disposition, 'unknown')

    def test_unsupported_constructs_have_fixed_codes(self):
        self.refuses(lambda: compile(rule(detection=dict(selection={'ProcessId|contains': 42}, condition='selection'))), 'unsupported_field')
        self.refuses(lambda: compile(rule(detection=dict(selection={'ProcessId': '42'}, condition='selection'))), 'unsupported_literal')
        self.refuses(lambda: compile(rule(detection=dict(selection={'ProcessId': [42]}, condition='selection'))), 'unsupported_literal')
        self.refuses(lambda: compile(rule(detection=dict(selection={'ProcessId': True}, condition='selection'))), 'unsupported_literal')
        self.refuses(lambda: compile(rule(detection=dict(selection={'ProcessId': 42}, condition='selection or other'))), 'unsupported_condition')
        self.refuses(lambda: compile(rule(logsource={'product': 'linux'})), 'unsupported_logsource')
        self.refuses(lambda: compile(rule(extra='PRIVATE')), 'unsupported_rule_shape')

    def test_mapping_revision_rule_pin_and_forgery_refusal(self):
        self.refuses(lambda: compile(expected_rule_identity='0' * 64), 'pin_mismatch')
        self.refuses(lambda: compile(expected_mapping_sha256='0' * 64), 'pin_mismatch')
        self.assertNotEqual(compile().digest, compile(mapping=replace(MAPPING, revision='mapping-v2')).digest)
        self.refuses(lambda: c.mapping_digest(c.Mapping('v1', (('ProcessId', 'other'),))), 'unsupported_field')
        forged = replace(compile(), predicates=(c.Predicate('process_id', 1),))
        self.refuses(lambda: c.evaluate(forged, rows=(), batch_complete=True, fixture_id='fixture', fixture_revision='v1'), 'pin_mismatch')
        self.refuses(lambda: c.compile_preview(object.__new__(c.revisions.RuleRevision), mapping=MAPPING,
                                               expected_rule_identity='0' * 64, expected_mapping_sha256='0' * 64))

    def test_hostile_compiled_fields_predicates_and_colliding_keys_never_compared(self):
        calls = []
        class Hostile:
            def __eq__(self, other):
                calls.append('comparison')
                raise RuntimeError('PRIVATE')
            def __hash__(self):
                calls.append('hash')
                return hash('row_id')
            def __str__(self):
                calls.append('format')
                raise RuntimeError('PRIVATE')
        poison = Hostile()
        good = compile()
        hostile_cases = [replace(good, **{name: poison}) for name in
                         ('rule_identity', 'source_sha256', 'mapping_sha256', 'digest')]
        hostile_cases += [replace(good, predicates=poison), replace(good, predicates=(poison,)),
                          replace(good, predicates=(c.Predicate(poison, 42),)),
                          replace(good, predicates=(c.Predicate('process_id', poison),)),
                          replace(good, predicates=(object.__new__(c.Predicate),))]
        for supplied in hostile_cases:
            self.refuses(lambda supplied=supplied: c.evaluate(supplied, rows=(), batch_complete=True,
                          fixture_id='fixture', fixture_revision='v1'))
        row = {poison: 'x', 'fields': {}}
        calls.clear()  # Dict construction invokes hashing; admission must not.
        self.refuses(lambda: evaluate((row,)))
        self.refuses(lambda: evaluate(({'row_id': 'x', 'fields': {poison: 1}},)))
        # The second dict is built before evaluate; discard its construction hash.
        self.assertNotIn('comparison', calls)
        self.assertNotIn('format', calls)
        calls.clear()
        inner = {poison: 1}
        calls.clear()
        self.refuses(lambda: evaluate(({'row_id': 'x', 'fields': inner},)))
        self.assertEqual(calls, [])
        error = c.CompileError('invalid_input')
        error.code = poison
        with patch.object(c, '_compile', side_effect=error):
            self.refuses(lambda: compile(), 'invalid_input')
        self.assertEqual(calls, [])

    def test_strict_json_duplicates_and_row_bounds(self):
        value = c.revisions.RuleRevision(ID, 'v1', c.revisions.FORMAT, b'{"title":"one","title":"two"}', c.revisions.OWNERSHIP)
        self.refuses(lambda: compile(value))
        self.refuses(lambda: evaluate((None,) * 257))
        self.refuses(lambda: evaluate(({'row_id': 'x', 'fields': {'process_id': True}},)))
        row = {'row_id': 'x', 'fields': {'event_id': 1}}
        self.refuses(lambda: evaluate((row, row)))
        self.refuses(lambda: evaluate((dict(row, raw='PRIVATE'),)))


if __name__ == '__main__':
    unittest.main()

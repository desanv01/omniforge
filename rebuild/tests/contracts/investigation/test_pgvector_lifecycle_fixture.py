"""Offline transaction/shape/refusal fakes, never a PostgreSQL substitute."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest

PATH = Path(__file__).resolve().parents[2] / 'integration/operations/pgvector_lifecycle_fixture.py'
SPEC = importlib.util.spec_from_file_location('pgvector_lifecycle_under_test', PATH)
f = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = f
SPEC.loader.exec_module(f)


class Result:
    def __init__(self, owner, rows=None):
        self.owner, self.rows = owner, rows
        self.returns_rows = rows is not None
    def fetchmany(self, bound):
        self.owner.bounds.append(bound)
        return self.rows[:bound]
    def close(self):
        self.owner.closed_results += 1


class Transaction:
    def __init__(self, owner):
        self.owner = owner
    def __enter__(self):
        if self.owner.active:
            raise RuntimeError('PRIVATE nested transaction')
        self.before = deepcopy(self.owner.state)
        self.owner.active = True
        return self
    def __exit__(self, kind, value, trace):
        self.owner.active = False
        if kind is not None:
            self.owner.state = self.before
            self.owner.rollbacks += 1


class Connection:
    def __init__(self):
        self.closed = self.invalidated = self.active = False
        self.engine = SimpleNamespace(echo=None, hide_parameters=True)
        self.state = dict(tables=set(), heads={}, docs=[])
        self.calls, self.bounds = [], []
        self.closed_results = self.rollbacks = 0
        self.qualified = [(11, 12, 160013, '0.8.0', 'public', True)]
        self.fail = None
    def in_transaction(self):
        return self.active
    def begin(self):
        return Transaction(self)
    def execute(self, statement, params=None):
        sql, p = str(statement), {} if params is None else params
        self.calls.append((sql, deepcopy(p)))
        if self.fail == sql:
            raise RuntimeError('PRIVATE driver data')
        rows = None
        if sql.startswith('SET LOCAL'):
            pass
        elif sql == f.QUALIFY:
            rows = self.qualified
        elif sql == f.ABSENT:
            rows = [tuple(name if name in self.state['tables'] else None for name in f.TABLES)]
        elif sql == f.CREATE_HEADS:
            self.state['tables'].add(f.TABLES[0])
        elif sql == f.CREATE_DOCS:
            self.state['tables'].add(f.TABLES[1])
        elif sql in f.DROP:
            self.state['tables'].discard(f.TABLES[1] if sql == f.DROP[0] else f.TABLES[0])
            if sql == f.DROP[0]:
                self.state['docs'] = []
            else:
                self.state['heads'] = {}
        elif sql == f.HEADS:
            rows = sorted(self.state['heads'].get(p['case_id'], []), reverse=True)
        elif sql == f.INSERT_HEAD:
            self.state['heads'].setdefault(p['case_id'], []).append(
                (p['generation'], p['corpus'], p['deleted']))
        elif sql == f.INSERT_DOC:
            self.state['docs'].append(deepcopy(p))
        elif sql == f.IDENTITY:
            rows = sorted(tuple(d[k] for k in ('subject','association','revision','original','recipe','vector_hash'))
                for d in self.state['docs'] if d['case_id'] == p['case_id'] and d['generation'] == p['generation'])
        elif sql == f.DELETE_DOCS:
            self.state['docs'] = [d for d in self.state['docs'] if d['case_id'] != p['case_id']]
        elif sql == f.RANK:
            heads = self.state['heads'].get(p['case_id'], [])
            head = max(heads) if heads else None
            rows = []
            if head and head[1] == p['corpus'] and not head[2]:
                query = json.loads(p['embedding'])
                for d in self.state['docs']:
                    if (d['case_id'], d['generation'], d['recipe']) == (p['case_id'], head[0], p['recipe']):
                        # Fixed orthonormal synthetic basis only; not pgvector emulation.
                        distance = 1.0 - sum(a*b for a,b in zip(query, json.loads(d['embedding'])))
                        rows.append((d['subject'], distance))
                rows.sort(key=lambda row: (row[1],row[0]))
        else:
            raise AssertionError('Unexpected SQL shape')
        return Result(self, rows)


class LifecycleTests(unittest.TestCase):
    def run_fixture(self, connection, **overrides):
        args = dict(opt_in=f.OPT_IN, apply_policy=lambda c: True, clock=lambda: 1.0)
        args.update(overrides)
        return f.exercise(connection, f.Qualification(11,12,'0.8.0'), **args)

    def test_explicit_opt_in_before_port_access(self):
        with self.assertRaises(f.FixtureRefused) as caught:
            f.exercise(object(), f.Qualification(11,12,'0.8.0'))
        self.assertEqual(caught.exception.cleanup, 'not_acquired')

    def test_busy_or_echoing_connection_refused_before_sql(self):
        for attribute, value in (('active',True), ('closed',True), ('invalidated',True)):
            c = Connection(); setattr(c,attribute,value)
            with self.assertRaises(f.FixtureRefused): self.run_fixture(c)
            self.assertEqual(c.calls, [])
        c = Connection(); c.engine.echo = 0
        with self.assertRaises(f.FixtureRefused): self.run_fixture(c)
        self.assertEqual(c.calls, [])

    def test_policy_and_reentrant_echo_refuse_before_sql(self):
        for policy in (lambda c: False, lambda c: setattr(c.engine,'echo',True) or True):
            c = Connection()
            with self.assertRaises(f.FixtureRefused): self.run_fixture(c,apply_policy=policy)
            self.assertEqual(c.calls, [])

    def test_exact_qualification_and_existing_table_not_adopted(self):
        for qualified in ([(11,12,170000,'0.8.0','public',True)],
                          [(99,12,160013,'0.8.0','public',True)],
                          [(11,12,160013,'0.8.0','private',True)]):
            c = Connection(); c.qualified = qualified
            with self.assertRaises(f.FixtureRefused): self.run_fixture(c)
            self.assertFalse(any(sql in (f.CREATE_HEADS,*f.DROP) for sql,p in c.calls))
        c = Connection(); c.state['tables'].add(f.TABLES[0])
        with self.assertRaises(f.FixtureRefused): self.run_fixture(c)
        self.assertEqual(c.state['tables'], {f.TABLES[0]})
        self.assertFalse(any(sql in f.DROP for sql,p in c.calls))

    def test_full_fake_lifecycle_and_physical_table_cleanup(self):
        c = Connection()
        receipt = self.run_fixture(c)
        self.assertEqual(receipt, f.Receipt())
        self.assertEqual(c.state, dict(tables=set(),heads={},docs=[]))
        self.assertFalse(c.active)
        self.assertFalse(c.closed)
        self.assertEqual(c.rollbacks, 2)  # mid-write and stale tombstone resurrection
        self.assertEqual(c.closed_results, len(c.calls))
        self.assertTrue(all(bound in (2,10) for bound in c.bounds))
        inserts = [p for sql,p in c.calls if sql == f.INSERT_DOC]
        self.assertEqual(len(inserts),25)  # 6+6+1 interrupted+6 rebuild+6 restore
        self.assertTrue(any(p['revision'] == 2 for p in inserts))
        self.assertEqual(len([1 for sql,p in c.calls if sql == f.RANK]),6)

    def test_ddl_failure_settles_independently(self):
        c = Connection(); c.fail = f.CREATE_DOCS
        with self.assertRaises(f.FixtureRefused) as caught: self.run_fixture(c)
        self.assertEqual(caught.exception.cleanup,'owned_temporary_relations_absent')
        self.assertEqual(c.state['tables'],set())
        self.assertTrue(all(any(sql == drop for sql,p in c.calls) for drop in f.DROP))

    def test_driver_error_is_redacted_and_owned_cleanup_attempted(self):
        c = Connection(); c.fail = f.INSERT_DOC
        with self.assertRaises(f.FixtureRefused) as caught: self.run_fixture(c)
        self.assertNotIn('PRIVATE',str(caught.exception))
        self.assertIsNone(caught.exception.__context__)
        self.assertEqual(caught.exception.cleanup,'owned_temporary_relations_absent')

    def test_cleanup_unknown_never_promoted(self):
        c = Connection(); c.fail = f.DROP[0]
        with self.assertRaises(f.FixtureRefused) as caught: self.run_fixture(c)
        self.assertEqual(caught.exception.cleanup,'unknown')

    def test_nonmonotonic_or_expired_clock_prevents_work(self):
        for ending in (0.0,32.0,float('nan')):
            ticks = iter((1.0,ending))
            c = Connection()
            with self.assertRaises(f.FixtureRefused): self.run_fixture(c,clock=lambda: next(ticks))
            self.assertEqual(c.calls,[])

    def test_sql_has_closed_names_parameterized_scope_and_bound(self):
        self.assertIn('OPERATOR(public.<=>)', f.RANK)
        for part in ('d.case_id=CAST(:case_id AS uuid)','h.corpus=:corpus','d.recipe=:recipe',
                     'NOT h.deleted','ORDER BY distance,d.subject COLLATE "C" LIMIT 8'):
            self.assertIn(part, f.RANK)
        for ddl in (f.CREATE_HEADS,f.CREATE_DOCS):
            self.assertTrue(ddl.startswith('CREATE TEMP TABLE'))
        fixture = f.build_fixture()
        for obs in f.supplied(fixture.development.corpus):
            self.assertEqual(len(json.loads(f.wire(obs))),384)
            self.assertEqual(len(f.numeric.canonical_vector(obs.components)),1536)
        self.assertEqual(len(f.supplied(fixture.development.corpus)),6)


if __name__ == '__main__':
    unittest.main()

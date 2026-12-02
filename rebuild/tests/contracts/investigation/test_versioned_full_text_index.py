"""Offline SQL-port transaction fixtures; no PostgreSQL, acquisition or mounts."""
from copy import deepcopy
import ast
from dataclasses import replace
import hashlib
import json
from types import SimpleNamespace
from pathlib import Path
import unittest
from uuid import UUID

from infra.investigation import versioned_full_text_index as v
from packages.contracts.investigation.exact_search import Snapshot, SuppliedEvidence

CASE = str(UUID(int=401))
NAMESPACE = v.Namespace(str(UUID(int=402)), 11, 12, 13)


def corpus(raw=b"alpha beta", revision=1, case=CASE):
    item = SuppliedEvidence(case, str(UUID(int=403)), revision, hashlib.sha256(raw).hexdigest(), len(raw), raw)
    return Snapshot(case, (item,))


class Result:
    def __init__(self, owner, rows=(), count=0, close_error=False):
        self.owner, self.rows, self.rowcount, self.close_error = owner, list(rows), count, close_error
        self.closed = False
    def mappings(self): return self
    def fetchmany(self, limit):
        self.owner.fetch_bounds.append(limit)
        return self.rows[:limit]
    def close(self):
        self.closed = True
        if self.close_error: raise RuntimeError("PRIVATE close diagnostic")


class Transaction:
    def __init__(self, connection):
        self.connection, self.before, self.is_active = connection, deepcopy(connection.state), True
    def commit(self):
        self.connection.commits += 1
        if self.connection.commit_failure == "before": raise RuntimeError("PRIVATE commit uncertainty")
        self.connection.active, self.is_active = False, False
        if self.connection.commit_failure == "after": raise RuntimeError("PRIVATE lost acknowledgement")
    def rollback(self):
        self.connection.rollbacks += 1
        self.connection.state = self.before
        self.connection.active, self.is_active = False, False


class Connection:
    """Explicit protocol mock, not an emulator or evidence of PostgreSQL semantics."""
    closed = invalidated = False
    dialect = SimpleNamespace(name="postgresql")
    def __init__(self):
        self.state = {"heads": {}, "documents": {}}
        self.active = False
        self.commits = self.rollbacks = 0
        self.commit_failure = self.fail_sql = self.close_sql = None
        self.results, self.statements, self.fetch_bounds = [], [], []
        self.search_rows = None
    def in_transaction(self): return self.active
    def get_isolation_level(self): return "READ COMMITTED"
    def begin(self):
        if self.active: raise AssertionError("Caller transaction adopted")
        self.active = True
        return Transaction(self)
    def execute(self, statement, parameters):
        sql, p = str(statement), dict(parameters)
        self.statements.append((sql, p))
        if self.fail_sql == sql: raise RuntimeError("PRIVATE SQL parameters")
        heads, docs = self.state["heads"], self.state["documents"]
        key = p.get("case_id")
        rows, count = [], 0
        if sql == v.QUALIFY_SQL:
            rows = [dict(database_oid=11, schema_oid=12, owner_oid=13, current_owner=True, encoding="UTF8")]
        elif sql == v.CATALOG_SQL:
            rows = [dict(name=name, kind=kind, owned=True, rls=False, triggers=0) for name, kind in (
                ("control", "r"), ("heads", "r"), ("documents", "r"), ("control_pkey", "i"),
                ("heads_pkey", "i"), ("documents_pkey", "i"), ("documents_terms", "i"))]
        elif sql == v.GUARD_SQL:
            rows = [dict(namespace_id=UUID(NAMESPACE.identity), format=1)]
        elif sql == v.INDEX_SQL:
            rows = [dict(method="gin", valid=True, ready=True, attributes=1, keys=1, column_name="terms", plain=True)]
        elif sql == v.HEAD_SQL:
            rows = [dict(heads[key])] if key in heads else []
        elif sql == v.LOAD_SQL:
            rows = [dict(item, association_id=UUID(item["association_id"]), terms_valid=True)
                    for item in docs.get(key, [])]
        elif sql == v.TOTAL_SQL:
            rows = [dict(cases=len(heads), bytes=sum(item["original_bytes"] for item in heads.values()))]
        elif sql == v.DELETE_DOCUMENTS_SQL:
            count = len(docs.pop(key, []))
        elif sql == v.INSERT_DOCUMENTS_SQL:
            docs[key] = [dict(item, generation=p["generation"]) for item in json.loads(p["documents"])]
            count = len(docs[key])
        elif sql in (v.INSERT_HEAD_SQL, v.UPDATE_HEAD_SQL):
            if sql == v.INSERT_HEAD_SQL or heads[key]["generation"] == p["expected_generation"]:
                heads[key] = dict(generation=p["generation"], corpus_sha256=p["corpus_sha256"],
                    documents=p["documents_count"], original_bytes=p["original_bytes"], expires_ms=p["expires_ms"])
                count = 1
        elif sql == v.DELETE_HEAD_SQL:
            if heads[key]["generation"] == p["expected_generation"] and heads[key]["corpus_sha256"] == p["corpus_sha256"]:
                heads[key] = dict(generation=p["expected_generation"] + 1, corpus_sha256=None,
                                  documents=0, original_bytes=0, expires_ms=0)
                count = 1
        elif sql == v.SEARCH_SQL:
            rows = self.search_rows or [dict(nodes=1, matched=len(docs.get(key, [])),
                document_id=item["document_id"], score=500000) for item in docs.get(key, [])]
            if not rows: rows = [dict(nodes=1, matched=0, document_id=None, score=None)]
        elif sql != "SET LOCAL search_path=pg_catalog":
            raise AssertionError("Unexpected SQL")
        result = Result(self, rows, count, self.close_sql == sql)
        self.results.append(result)
        return result
    def close(self): raise AssertionError("Borrowed connection closed")


class VersionedIndexProof(unittest.TestCase):
    def setUp(self):
        self.connection, self.original = Connection(), corpus()
        self.index = v.VersionedFullTextIndex(self.connection, NAMESPACE)
        self.scope = v.declare_scope(self.original, expected_corpus_sha256=self.original.identity)
        self.now = 1000
        self.allowed = True
        self.authority_calls = []
    def authority(self, scope):
        self.authority_calls.append(scope)
        self.assertIsNot(scope, self.scope)
        return self.allowed
    def ports(self): return dict(current_authority=self.authority, now_ms=lambda:self.now)
    def publish(self, snapshot=None, generation=0, expires=50000, **ports):
        snapshot = snapshot or self.original
        return self.index.publish(snapshot, expected_corpus_sha256=snapshot.identity,
            expected_generation=generation, expires_ms=expires, **(ports or self.ports()))
    def search(self, **ports):
        return self.index.search(self.scope, "alpha", expected_generation=1, **(ports or self.ports()))
    def refuses(self, callback):
        with self.assertRaises(v.IndexError) as caught: callback()
        self.assertEqual(str(caught.exception), "Versioned supplied full-text index unavailable.")
        self.assertIsNone(caught.exception.__context__)
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn("PRIVATE", str(caught.exception))

    def test_atomic_publication_read_and_exact_idempotent_rebuild(self):
        receipt = self.publish()
        self.assertEqual((receipt.generation, receipt.status), (1, "published"))
        before = deepcopy(self.connection.state)
        replay = self.publish(generation=1)
        self.assertEqual((replay.generation, replay.status), (1, "unchanged"))
        self.assertEqual(before, self.connection.state)
        result = self.search()
        self.assertEqual((result.status, result.match_count), ("ranked", 1))
        self.assertEqual(result.documents[0].document_identity, self.scope.members[0].document_identity)
        self.assertEqual(result.unit, "document_candidates_not_byte_citations")
        self.assertNotIn("alpha", result.canonical_json())
        self.assertTrue(all(result.closed for result in self.connection.results))
        self.assertFalse(self.connection.active)

    def test_generation_cas_rollback_and_no_partial_index(self):
        self.publish()
        before = deepcopy(self.connection.state)
        changed = corpus(b"different authoritative original", 2)
        self.refuses(lambda:self.publish(changed, generation=0))
        self.connection.fail_sql = v.UPDATE_HEAD_SQL
        self.refuses(lambda:self.publish(changed, generation=1))
        self.assertEqual(before, self.connection.state)
        self.assertGreaterEqual(self.connection.rollbacks, 2)
        self.connection.fail_sql = None
        self.assertEqual(self.publish(changed, generation=1).generation, 2)
        self.refuses(self.search)
        self.assertEqual(self.publish(generation=2).generation, 3)
        self.assertEqual(self.connection.state["heads"][CASE]["corpus_sha256"], self.scope.corpus_sha256)

    def test_authority_before_after_staging_and_postcommit_disclosure(self):
        self.allowed = False
        self.refuses(self.publish)
        self.assertEqual(self.connection.state["heads"], {})
        self.allowed = True
        calls = []
        def revoke(scope):
            calls.append(scope)
            return len(calls) < 3
        self.refuses(lambda:self.publish(current_authority=revoke, now_ms=lambda:self.now))
        self.assertEqual(self.connection.state["heads"], {})
        self.publish()
        self.allowed = False
        self.refuses(self.search)
        calls.clear()
        def deny_last(scope):
            calls.append(scope)
            return len(calls) < 4  # read precheck, leasecheck, precommit, postcommit
        self.refuses(lambda:self.search(current_authority=deny_last, now_ms=lambda:self.now))
        self.refuses(self.search)  # postcommit uncertainty latches handle

    def test_deletion_tombstone_prevents_aba_and_does_not_disclose_traces(self):
        self.publish()
        self.allowed = False
        self.refuses(lambda:self.index.delete(self.scope, expected_generation=1, **self.ports()))
        self.assertTrue(self.connection.state["documents"][CASE])
        self.allowed = True
        deleted = self.index.delete(self.scope, expected_generation=1, **self.ports())
        self.assertEqual(deleted, v.Deletion())
        self.assertNotIn(CASE, repr(deleted))
        self.assertNotIn(CASE, self.connection.state["documents"])
        self.assertEqual(self.connection.state["heads"][CASE]["generation"], 2)
        self.refuses(lambda:self.publish(generation=0))
        self.assertEqual(self.publish(generation=2).generation, 3)
        self.refuses(self.search)

    def test_lease_and_clock_bounds_never_renew_on_read(self):
        self.refuses(lambda:self.publish(expires=61001))
        self.publish()
        self.now = 50000
        self.refuses(self.search)
        self.assertEqual(self.connection.state["heads"][CASE]["expires_ms"], 50000)
        self.now = 1000
        times = iter((1000, 999))
        self.refuses(lambda:self.search(current_authority=self.authority, now_ms=lambda:next(times)))
        self.refuses(lambda:self.search(current_authority=self.authority, now_ms=lambda:True))
        self.assertFalse(self.index._busy)

    def test_deadline_is_checked_after_authority_callback_before_release(self):
        self.publish()
        calls = []
        def expired(scope):
            calls.append(scope)
            if len(calls) == 4:
                self.now = 50000
            return True
        self.refuses(lambda:self.search(current_authority=expired, now_ms=lambda:self.now))
        self.assertTrue(self.index._latched)

    def test_distinct_no_terms_no_matches_and_empty_corpus(self):
        self.publish()
        for nodes, status, count in ((0, "no_terms", None), (1, "no_matches", 0)):
            self.connection.search_rows = [dict(nodes=nodes, matched=0, document_id=None, score=None)]
            result = self.search()
            self.assertEqual((result.status, result.match_count), (status, count))
        empty = Snapshot(CASE, ())
        receipt = self.publish(empty, generation=1)
        scope = v.declare_scope(empty, expected_corpus_sha256=empty.identity)
        result = self.index.search(scope, "alpha", expected_generation=receipt.generation, **self.ports())
        self.assertEqual(result.status, "empty_corpus")

    def test_corrupt_scope_member_or_vector_refuses_before_result(self):
        self.publish()
        self.refuses(lambda:self.index.search(replace(self.scope, case_id=str(UUID(int=404))), "alpha",
            expected_generation=1, **self.ports()))
        document = self.connection.state["documents"][CASE][0]
        document["content"] = "PRIVATE corrupted original"
        self.refuses(self.search)
        document["content"] = "alpha beta"
        document["document_id"] = "f" * 64
        self.refuses(self.search)
        self.refuses(lambda:v.declare_scope(self.original, expected_corpus_sha256="f" * 64))

    def test_uncertain_commit_and_close_failure_release_nothing_and_latch(self):
        self.connection.commit_failure = "after"
        self.refuses(self.publish)
        self.assertIn(CASE, self.connection.state["heads"])
        self.refuses(self.search)
        self.assertTrue(self.index._latched)
        second = Connection()
        index = v.VersionedFullTextIndex(second, NAMESPACE)
        second.close_sql = v.GUARD_SQL
        self.refuses(lambda:index.publish(self.original, expected_corpus_sha256=self.original.identity,
            expected_generation=0, expires_ms=50000, **self.ports()))
        self.assertTrue(index._latched)
        self.assertFalse(second.active)

    def test_reentry_interruption_and_caller_transaction_ownership(self):
        self.publish()
        def reenter(scope):
            self.refuses(self.search)
            return True
        self.assertEqual(self.search(current_authority=reenter, now_ms=lambda:self.now).status, "ranked")
        def interrupt(scope): raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.search(current_authority=interrupt, now_ms=lambda:self.now)
        self.assertFalse(self.connection.active)
        transaction = self.connection.begin()
        before = self.connection.rollbacks
        self.refuses(self.search)
        self.assertTrue(transaction.is_active)
        self.assertEqual(before, self.connection.rollbacks)
        transaction.rollback()
        self.index.close()
        self.refuses(self.search)

    def test_fixed_catalog_and_parameter_sql_and_forged_metadata(self):
        self.publish()
        self.search()
        self.assertIn("pg_catalog.to_tsvector('pg_catalog.simple'::pg_catalog.regconfig", v.INSERT_DOCUMENTS_SQL)
        self.assertIn("pg_catalog.ts_rank_cd", v.SEARCH_SQL)
        self.assertIn("OPERATOR(pg_catalog.@@)", v.SEARCH_SQL)
        self.assertIn("FOR UPDATE", v.GUARD_SQL)
        self.assertIn("generation=:expected_generation", v.UPDATE_HEAD_SQL)
        self.assertTrue(all("alpha beta" not in sql for sql, _ in self.connection.statements))
        self.refuses(lambda:v.declare_scope(object(), expected_corpus_sha256="a" * 64))
        self.refuses(lambda:v.VersionedFullTextIndex(self.connection, object.__new__(v.Namespace)))
        self.refuses(lambda:self.index.search(replace(self.scope, members=(object(),)), "alpha", expected_generation=1, **self.ports()))

    def test_prepared_real_profile_is_parseable_without_runner_or_connection_acquisition(self):
        path = Path(__file__).resolve().parents[2] / "integration/operations/versioned_full_text_index_profile.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        self.assertFalse(any(isinstance(node, ast.If) for node in tree.body))
        entry = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                     and node.name == "exercise_versioned_index_profile")
        self.assertEqual([argument.arg for argument in entry.args.args], ["connection", "competing_connection", "namespace"])
        self.assertEqual([argument.arg for argument in entry.args.kwonlyargs], ["apply_policy"])
        calls = [node.func for node in ast.walk(tree) if isinstance(node, ast.Call)]
        self.assertFalse(any(isinstance(call, ast.Attribute) and call.attr in ("connect", "create_engine") for call in calls))


if __name__ == "__main__": unittest.main()

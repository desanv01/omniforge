"""Opt-in borrowed-connection PG16/pgvector proof; no connection acquisition.

Only fixed session-local temporary relations are created. Main must qualify a
new isolated database, logging/privacy, connect timeout and connection custody.
No embedding model or provider is invoked; basis vectors are supplied fixtures.
"""
from dataclasses import dataclass, replace
import math
import time

from sqlalchemy import text

from infra.investigation.vector_benchmark_fixture import build_fixture
from packages.contracts.investigation import embedding_observation as numeric
from packages.contracts.investigation.exact_search import Snapshot

OPT_IN = 'synthetic-pgvector-lifecycle-only-v1'
TABLES = ('of_vector_heads_v1', 'of_vector_docs_v1')
QUALIFY = """SELECT d.oid, r.oid, current_setting('server_version_num')::int,
 e.extversion, n.nspname, d.datdba = r.oid
 FROM pg_catalog.pg_database d, pg_catalog.pg_roles r,
 pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid=e.extnamespace
 WHERE d.datname=current_database() AND r.rolname=current_user
 AND e.extname='vector'"""
ABSENT = """SELECT pg_catalog.to_regclass('pg_temp.of_vector_heads_v1'),
 pg_catalog.to_regclass('pg_temp.of_vector_docs_v1')"""
CREATE_HEADS = """CREATE TEMP TABLE of_vector_heads_v1 (
 case_id uuid NOT NULL, generation integer NOT NULL CHECK(generation BETWEEN 1 AND 16),
 corpus char(64) NOT NULL, deleted boolean NOT NULL,
 PRIMARY KEY(case_id,generation)) ON COMMIT PRESERVE ROWS"""
CREATE_DOCS = """CREATE TEMP TABLE of_vector_docs_v1 (
 case_id uuid NOT NULL, generation integer NOT NULL, subject char(64) NOT NULL,
 association uuid NOT NULL, revision bigint NOT NULL CHECK(revision>0),
 original char(64) NOT NULL, recipe char(64) NOT NULL, vector_hash char(64) NOT NULL,
 embedding public.vector(384) NOT NULL,
 PRIMARY KEY(case_id,generation,subject), UNIQUE(case_id,generation,association),
 FOREIGN KEY(case_id,generation) REFERENCES pg_temp.of_vector_heads_v1)
 ON COMMIT PRESERVE ROWS"""
HEADS = """SELECT generation,corpus,deleted FROM pg_temp.of_vector_heads_v1
 WHERE case_id=CAST(:case_id AS uuid) ORDER BY generation DESC LIMIT 9"""
INSERT_HEAD = """INSERT INTO pg_temp.of_vector_heads_v1 VALUES
 (CAST(:case_id AS uuid),:generation,:corpus,:deleted)"""
INSERT_DOC = """INSERT INTO pg_temp.of_vector_docs_v1 VALUES
 (CAST(:case_id AS uuid),:generation,:subject,CAST(:association AS uuid),:revision,
 :original,:recipe,:vector_hash,CAST(:embedding AS public.vector))"""
IDENTITY = """SELECT subject,association::text,revision,original,recipe,vector_hash
 FROM pg_temp.of_vector_docs_v1 WHERE case_id=CAST(:case_id AS uuid)
 AND generation=:generation ORDER BY subject COLLATE "C" LIMIT 9"""
RANK = """SELECT d.subject,d.embedding OPERATOR(public.<=>)
 CAST(:embedding AS public.vector) AS distance
 FROM pg_temp.of_vector_docs_v1 d JOIN pg_temp.of_vector_heads_v1 h
 ON (d.case_id,d.generation)=(h.case_id,h.generation)
 WHERE d.case_id=CAST(:case_id AS uuid) AND h.corpus=:corpus AND NOT h.deleted
 AND d.recipe=:recipe AND h.generation=(SELECT max(generation)
 FROM pg_temp.of_vector_heads_v1 WHERE case_id=CAST(:case_id AS uuid))
 ORDER BY distance,d.subject COLLATE "C" LIMIT 8"""
DELETE_DOCS = 'DELETE FROM pg_temp.of_vector_docs_v1 WHERE case_id=CAST(:case_id AS uuid)'
DROP = ('DROP TABLE IF EXISTS pg_temp.of_vector_docs_v1',
        'DROP TABLE IF EXISTS pg_temp.of_vector_heads_v1')


class FixtureRefused(ValueError):
    def __init__(self, cleanup):
        super().__init__('Synthetic pgvector lifecycle refused.')
        self.cleanup = cleanup  # closed status only; never raw SQL/driver diagnostics


class _Interrupted(Exception):
    pass


@dataclass(frozen=True, slots=True)
class Qualification:
    database_oid: int
    owner_oid: int
    extension_version: str


@dataclass(frozen=True, slots=True)
class Receipt:
    result: str = 'synthetic_supplied_vector_lifecycle_exercised'
    cases: int = 2
    documents_per_case: int = 6
    rank_checks: int = 5
    cleanup: str = 'owned_temporary_relations_absent'
    scope: str = 'borrowed_session_synthetic_numeric_only'


def _require(value):
    if value is not True:
        raise ValueError()


def supplied(snapshot):
    """Reuse exact source/revision bindings; no semantic quality is implied."""
    recipe = numeric.Recipe('1'*64, '2'*64, '3'*64, '4'*64)
    values = []
    for index, item in enumerate(sorted(snapshot.items, key=lambda x: x.association_id)):
        subject = numeric.document_subject(snapshot, item.association_id,
            expected_corpus_sha256=snapshot.identity)
        vector = tuple(1.0 if axis == index else 0.0 for axis in range(384))
        values.append(numeric.observe(subject, recipe, vector,
            expected_recipe_sha256=recipe.identity))
    return tuple(values)


def wire(observation):
    admitted = numeric.admit_observation(observation)
    return '[' + ','.join(format(v, '.9g') for v in admitted.components) + ']'


class _Run:
    def __init__(self, connection, clock):
        self.connection, self.clock = connection, clock
        self.start = clock()
        _require(type(self.start) is float and math.isfinite(self.start))
        self.last, self.calls = self.start, 0

    def execute(self, sql, params=None):
        now = self.clock()
        _require(type(now) is float and math.isfinite(now) and self.last <= now <= self.start+30.0)
        self.last = now
        self.calls += 1
        _require(self.calls <= 160)
        result = self.connection.execute(text(sql), {} if params is None else params)
        try:
            if result.returns_rows:
                rows = result.fetchmany(10)
                _require(len(rows) <= 9)
                return [tuple(row) for row in rows]
            return []
        finally:
            result.close()

    def transaction(self):
        return self.connection.begin()

    def bounds(self):
        self.execute("SET LOCAL statement_timeout = '1500ms'")
        self.execute("SET LOCAL lock_timeout = '500ms'")
        self.execute("SET LOCAL idle_in_transaction_session_timeout = '2000ms'")

    def identity(self, snapshot, generation, observations):
        rows = self.execute(IDENTITY, dict(case_id=snapshot.case_id, generation=generation))
        expected = sorted((v.subject.identity, v.subject.association_id, v.subject.revision,
            v.subject.original_sha256, v.recipe.identity, v.vector_sha256) for v in observations)
        _require(rows == expected)

    def publish(self, snapshot, generation, *, interrupt=False):
        observations = supplied(snapshot)
        with self.transaction():
            self.bounds()
            heads = self.execute(HEADS, dict(case_id=snapshot.case_id))
            if heads and heads[0] == (generation, snapshot.identity, False):
                self.identity(snapshot, generation, observations)
                return
            _require(generation == (heads[0][0]+1 if heads else 1))
            self.execute(INSERT_HEAD, dict(case_id=snapshot.case_id, generation=generation,
                corpus=snapshot.identity, deleted=False))
            for index, v in enumerate(observations):
                self.execute(INSERT_DOC, dict(case_id=snapshot.case_id, generation=generation,
                    subject=v.subject.identity, association=v.subject.association_id,
                    revision=v.subject.revision, original=v.subject.original_sha256,
                    recipe=v.recipe.identity, vector_hash=v.vector_sha256, embedding=wire(v)))
                if interrupt and index == 0:
                    raise _Interrupted()
            self.identity(snapshot, generation, observations)

    def compare(self, split):
        docs = supplied(split.corpus)
        query = numeric.observe(split.query_subjects[0], docs[0].recipe,
            docs[0].components, expected_recipe_sha256=docs[0].recipe.identity)
        expected = numeric.rank_supplied(query, docs, expected_subjects=split.subjects,
            expected_recipe_sha256=query.recipe.identity)
        with self.transaction():
            self.bounds()
            rows = self.execute(RANK, dict(case_id=split.corpus.case_id,
                corpus=split.corpus.identity, recipe=query.recipe.identity, embedding=wire(query)))
        _require(len(rows) == len(expected.candidates))
        for row, candidate in zip(rows, expected.candidates):
            _require(row[0] == candidate.subject_identity and type(row[1]) is float
                and math.isfinite(row[1]) and abs(row[1]-candidate.distance) <= 1e-6)
        return rows


def exercise(connection, qualification, *, opt_in=None, apply_policy=None, clock=time.monotonic):
    """No acquisition/commit of caller work. Policy must verify privacy and bounds.

    The caller owns connection closure/pool/cluster settlement. Deadline is
    cooperative between calls; per-statement server timeouts bound SQL only.
    """
    owned = False
    cleanup = 'not_acquired'
    success = False
    try:
        _require(type(opt_in) is str and opt_in == OPT_IN)
        _require(type(qualification) is Qualification)
        _require(type(qualification.database_oid) is int and qualification.database_oid > 0
            and type(qualification.owner_oid) is int and qualification.owner_oid > 0)
        _require(type(qualification.extension_version) is str
            and 1 <= len(qualification.extension_version) <= 24
            and all(c in '0123456789.' for c in qualification.extension_version))
        _require(callable(apply_policy) and callable(clock))
        _require(connection.closed is False and connection.invalidated is False
            and connection.in_transaction() is False)
        _require(connection.engine.echo is None or connection.engine.echo is False)
        _require(connection.engine.hide_parameters is True)
        run = _Run(connection, clock)
        with run.transaction():
            _require(apply_policy(connection) is True)
            _require(connection.engine.echo is None or connection.engine.echo is False)
            _require(connection.engine.hide_parameters is True)
            run.bounds()
            rows = run.execute(QUALIFY)
            _require(len(rows) == 1)
            db, owner, version, extension, schema, is_owner = rows[0]
            _require((db, owner, extension, schema, is_owner) ==
                (qualification.database_oid, qualification.owner_oid,
                 qualification.extension_version, 'public', True)
                and type(version) is int and 160000 <= version < 170000)
            _require(run.execute(ABSENT) == [(None, None)])
            owned, cleanup = True, 'unknown'
            # Both creations are transactional. No persistent schema or objects.
            run.execute(CREATE_HEADS)
            run.execute(CREATE_DOCS)
        owned, cleanup = True, 'unknown'
        fixture = build_fixture()
        _require(fixture.identity == 'd82ecd33ab26596f1559fe239a3218c2636c6c71aa75a86a297758be254877c2')
        left, right = fixture.development, fixture.evaluation
        _require(len(left.corpus.items) == len(right.corpus.items) == 6)
        run.publish(left.corpus, 1)
        run.publish(left.corpus, 1)  # equality, including exact identity/revision
        run.publish(right.corpus, 1)
        before = run.compare(left)
        run.compare(right)  # nonmatching case has the same numeric basis vectors
        changed = Snapshot(left.corpus.case_id,
            tuple(replace(item, revision=item.revision+1) for item in left.corpus.items))
        interrupted = False
        try:
            run.publish(changed, 2, interrupt=True)
        except _Interrupted:
            interrupted = True
        _require(interrupted)
        with run.transaction():
            run.bounds()
            _require(run.execute(HEADS, dict(case_id=left.corpus.case_id)) ==
                [(1, left.corpus.identity, False)])
            run.identity(left.corpus, 1, supplied(left.corpus))
        run.publish(changed, 2)  # complete rebuild with newly bound revision IDs
        rebuilt = replace(left, corpus=changed,
            subjects=tuple(v.subject for v in supplied(changed)),
            query_subjects=tuple(replace(q, corpus_sha256=changed.identity) for q in left.query_subjects))
        run.compare(rebuilt)
        with run.transaction():
            run.bounds()
            run.identity(changed, 2, supplied(changed))
            run.execute(INSERT_HEAD, dict(case_id=left.corpus.case_id, generation=3,
                corpus=changed.identity, deleted=True))
            run.execute(DELETE_DOCS, dict(case_id=left.corpus.case_id))
        with run.transaction():
            run.bounds()
            _require(run.execute(RANK, dict(case_id=left.corpus.case_id,
                corpus=left.corpus.identity, recipe=supplied(left.corpus)[0].recipe.identity,
                embedding=wire(supplied(left.corpus)[0]))) == [])
        refused = False
        try:
            run.publish(left.corpus, 1)
        except ValueError:
            refused = True
        _require(refused)  # stale resurrection cannot erase the generation3 tombstone
        run.publish(left.corpus, 4)  # explicit higher generation restore from supplied originals
        _require(run.compare(left) == before)
        run.compare(right)
        with run.transaction():
            run.bounds()
            _require(run.execute(HEADS, dict(case_id=left.corpus.case_id)) == [
                (4, left.corpus.identity, False), (3, changed.identity, True),
                (2, changed.identity, False), (1, left.corpus.identity, False)])
        success = True
    except Exception:
        pass
    finally:
        if owned:
            try:
                # Independent cleanup budget; not defeated by expired work clock.
                with connection.begin():
                    for sql in ("SET LOCAL statement_timeout = '1500ms'",
                                "SET LOCAL lock_timeout = '500ms'", *DROP):
                        result = connection.execute(text(sql))
                        result.close()
                    result = connection.execute(text(ABSENT))
                    try:
                        _require([tuple(row) for row in result.fetchmany(2)] == [(None, None)])
                    finally:
                        result.close()
                cleanup = 'owned_temporary_relations_absent'
            except Exception:
                cleanup = 'unknown'
    if not success or cleanup != 'owned_temporary_relations_absent':
        raise FixtureRefused(cleanup) from None
    return Receipt()

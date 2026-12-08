# Supplied-vector PostgreSQL lifecycle fixture

Status: **prepared database proof; ten offline cases passed on 8 December 2026**.
No PostgreSQL connection, Docker operation, model, provider, download, package
installation or persistent schema/migration was used in this delivery. E3.1
ranked retrieval and E3.4 lifecycle acceptance still require Main's actual
disposable database release and independent evidence review.

## Scope and source

The new `tests/integration/operations/pgvector_lifecycle_fixture.py` exposes
`exercise(connection, Qualification(database_oid, owner_oid, extension_version),
opt_in=OPT_IN, apply_policy=..., clock=...)`. Nothing executes at import beyond
declarations and imports of existing dependencies. There is no CLI, connection
acquisition, database discovery, environment/configuration access or fallback.

It reuses `packages/contracts/investigation/embedding_observation.py` admission,
subject and recipe identities, binary32 canonicalization and Python cosine
reference, and the existing fixed development/evaluation corpus in
`infra/investigation/vector_benchmark_fixture.py`. The corpus identity is pinned
to `d82ecd33ab26596f1559fe239a3218c2636c6c71aa75a86a297758be254877c2`.
Each case supplies six explicit orthonormal basis vectors of 384 dimensions.
They are normalized synthetic numeric observations, not outputs of an encoder.
Recipe digests are synthetic declarations, not verified model artifacts.
No relevance, semantic benefit, speed, production vector-index adoption or model
quality can be inferred from this fixture.

## Main's actual release contract

Main must supply one exclusively owned, idle connection to a newly isolated
disposable PostgreSQL 16 database, with a previously admitted pgvector version
installed in `public`, SQLAlchemy already available, database-owner authority
and exact positive database/user OIDs and extension version. There is no
extension installation or creation of a persistent schema. The fixture does
not itself establish physical database isolation: this is a trusted harness
qualification obligation, not something a matching OID proves.

The exact opt-in string is required before port access. The connection must
be open, valid, outside any transaction, with `engine.echo` exactly None or
False and `hide_parameters` exactly True. In the first owned transaction,
Main's `apply_policy(connection)` must configure **and verify** the isolated
session's disclosure controls (including server error/statement/audit logging),
finite connect/driver bounds and supported session settings, then return
exact True. Echo and parameter-hiding are checked again after this callback.
The fixture independently reads the current catalog database/user identities,
PG16 version range, extension version/schema and current database ownership.
Main must qualify extension/type/operator integrity and absence of concurrent
session users; this helper does not audit a potentially hostile database.

Only two fixed temporary tables are created: `pg_temp.of_vector_heads_v1` and
`pg_temp.of_vector_docs_v1`. Both must be absent before acquisition; existing
tables are refused and never adopted or dropped. SQL uses fixed relation names,
explicit `public.vector(384)` and `OPERATOR(public.<=>)`, bound values, exact
case/corpus/recipe restrictions, latest generation selection, explicit C-order
identity ties and a maximum eight ranked rows. Readouts have bounded fetches;
identity equality includes association, revision, original digest, recipe and
canonical vector digest. Source text is never stored in these tables.

Transactions set local statement (1500ms), lock (500ms) and idle-in-transaction
(2000ms) limits. Work has a monotonic 30-second cooperative deadline and at most
160 SQL calls. These checks cannot interrupt a blocked Python/driver call;
server statement limits are not a process-wide wall-clock guarantee. Main
retains physical connection, pool, server and logging settlement ownership.

## Prepared actual observations

The actual entry point will check these invariants, refusing on any mismatch:

1. Six documents in each of two disjoint cases are published. Repeating the
   first publication verifies exact row equality without duplicate ingestion.
   Initial rankings in both cases are compared with the existing Python cosine
   reference. Both cases deliberately share numeric vectors, so filtering is
   exercised independently of numeric similarity.
2. A revision-changing publication raises a controlled interruption after one
   document insert. Transaction rollback must preserve generation1 and every
   original row. A complete generation2 rebuild uses newly bound subject IDs
   and revisions and receives a third reference-rank comparison.
3. Generation3 is an append-only tombstone in this fixture's write protocol;
   all old case-vector rows are physically deleted. Ranking must return empty.
   Stale generation1 resurrection is refused. The tombstone is never updated
   or removed by the fixture's publication operations.
4. Explicit generation4 restores from the supplied original corpus. Its rank
   and distances must equal the initial observation. The foreign case must
   still match its own Python reference. The five nonempty rank checks use
   exact identity order and absolute distance tolerance 1e-6. A final head
   readout must preserve all four generations including the tombstone.
5. Finally, only the acquired temporary tables are dropped and their absence
   is verified before a success receipt is returned. Cleanup uses an independent
   server-bounded transaction even after work deadline failure. Failure or
   unobserved cleanup produces only a fixed `FixtureRefused` and closed cleanup
   status; it never becomes a successful receipt. A failed cleanup transaction
   can leave both tables present. Main must settle/close the borrowed session;
   no claim of physical connection closure is made by this helper.

Tombstone immutability here means preservation by this closed fixture protocol,
not an installed authorization rule or database trigger against arbitrary SQL.
Restore is a supplied-data rebuild in the same temporary session, not PostgreSQL
backup/PITR, process crash recovery, retained product data or product mounting.

## Actual offline evidence

One focused command was executed from the sibling root using the existing
Python environment, with bytecode writing disabled:

```text
python -B -m unittest discover -s tests/contracts/investigation -p test_pgvector_lifecycle_fixture.py -v
Ran 10 tests in 0.463s
OK
```

These are fake SQL-port and source-shape checks only. They exercise opt-in
before port access, busy/closed/invalidated/echo rejection, policy refusal and
reentrant echo changes, wrong platform/catalog/namespace qualification,
non-adoption of existing tables, full synthetic lifecycle including rollback
and stale resurrection, transactional DDL failure cleanup, fixed error
redaction, cleanup-unknown refusal, clock refusal, bounded fetches, bound SQL
scope and normalized384 vector shape. The fake computes only the fixed basis
dot products; it does not implement PostgreSQL, SQL parsing, pgvector or TLS.

No tests were skipped and no database proof was run. Main still owns source
review, exact integration pins, any CI changes, actual database/dependency
qualification, the single disposable runtime release and observed cleanup.

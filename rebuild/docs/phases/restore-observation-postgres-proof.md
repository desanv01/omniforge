# Isolated PostgreSQL restore observation proof

The integration companion is prepared for Main's disposable backup and restore
fixture. It consumes two existing caller-owned
`tests.integration.operations.backup_restore_fixture.Resource` objects and
independently retained backup custody. Execution against PostgreSQL is pending.

## Controller sequence

1. Reuse the shipped quiescent fixture procedure to provision separate disposable
   databases, engines, and canonical private artifact roots. Pin each database's
   full fixture identity and each root's device and inode independently. Configure
   finite statement and lock timeouts and provide the fixture role access to
   `pg_catalog.pg_control_system()`. Use synchronous PostgreSQL SQLAlchemy
   engines with psycopg and native autocommit disabled. An explicit isolation
   execution option, if supplied, must be `REPEATABLE READ`. Keep both engine
   pools settled, keep unrelated writers absent, and use the shipped fixture to
   seed the deterministic synthetic source.
2. With the source quiescent and before restore, call
   `capture_source_observation(source, destination, fixture_id=fixture_id,
   snapshot_id=snapshot_id)`. Retain the returned source observation and its
   `observation_sha256(before)` independently of the destination.
3. Create and authorize the versioned backup declaration and exact wire using
   the fixture's existing controller. Retain the independently established
   `AuthorizedBackup` pins for source, destination, snapshot, manifest, wire,
   and the before-observation hash. The existing controller owns verification
   of the received bundle, feeding the same verified bytes into restore, and
   settling both the restore process and the artifact files.
4. Once the disposable destination is restored and settled, open the retained
   verified bundle at its beginning. Call
   `prove_restored_observation(source, destination, fixture_id=fixture_id,
   before=before, authorization=authorization, declaration=declaration,
   bundle_stream=stream)`. It checks the retained source digest and custody
   identifiers, observes the destination, and passes both observations and the
   caller's stream to the shipped preservation comparator. The caller closes the
   bundle stream and disposes both engines when its own evidence capture ends.

Each collection opens one connection on the selected caller-owned engine.
It establishes a native PostgreSQL read-only `REPEATABLE READ` transaction and
sets the effective search path to `pg_catalog, public`. It checks the database
identity and the canonical root, then uses the shipped collector and case-grant
reader over that same snapshot. The companion rolls back its read transaction,
closes its connection, and checks the caller's pool for zero checkouts before
completing the observation. It requires the fixture's exact selected table counts,
synthetic row keys and object links, and two exact artifact sizes and SHA-256
digests. The comparator checks the frozen row metadata across observations and
the independently pinned manifest and bundle wire.

The returned preservation receipt applies to the selected synthetic fixture.
The controller owns actual dump and restore operations and the quiescent window.
The grant and publication checks establish authority visible within the held
snapshots. Provisioning, credential handling, and later revocation checks are
outside this proof.

## Inert contract check

```text
python -B -m unittest tests.integration.core.restore_preservation_observation.InertContractTest -v
Ran 1 test in 0.006s
OK
```

The inert check verifies snapshot setup SQL and caller-pool completion ordering
with doubles. It ran in the existing Phase 1 Python environment and opened no
database connection, artifact root, or restore process. Actual PostgreSQL and
bundle-restore evidence must come from Main's separately owned run.

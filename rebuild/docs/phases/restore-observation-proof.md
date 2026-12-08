# Restore observation collection

The collector supplies a canonical `Observation` to the P11/P12 restore
preservation validator. It inventories the five selected tables in an isolated
fixture, hashes an explicit nonsecret row projection, and independently reads
every associated object through case-grant authority. The backup manifest
contract supplies the member and byte bounds. The preservation validator
compares the observed source IDs, sizes and digests against the independently
authorized manifest and bundle.

## Caller-owned resources

1. Pin the isolated database identity and the canonical private artifact root.
   Supply the expected `ResourceIdentity`, database role, backup snapshot ID,
   and trusted fixture principal UUID. The collector reads the PostgreSQL
   system ID, database name and OID and verifies the effective role. The role
   needs read access to the selected tables, schema version, and
   `pg_catalog.pg_control_system()`. Supply a trusted `probe_root()` that
   identifies the same canonical root used by the artifact reader and reports
   its device and inode. Keep that root stable and quiescent across collection.
2. Open the synchronous PostgreSQL SQLAlchemy connection with the psycopg
   dialect and start the caller-owned native read-only `REPEATABLE READ` or
   `SERIALIZABLE` transaction before invoking the collector or binding the
   reader. The collector requires an active SQLAlchemy root transaction,
   native PostgreSQL `INTRANS` status, and `native.autocommit is False`.
   A SQLAlchemy `begin()` alone can leave the native connection idle. Configure
   finite statement and lock timeouts. The required effective search path is
   `pg_catalog, public`. The collector refuses row-filtered inventory, an
   unexpected schema revision, and unsupported isolation execution options.
   The engine, dialect, SQLAlchemy transaction, pool proxy, psycopg connection,
   libpq handle, and backend PID remain pinned across SQL and artifact reads.
   The first and last PostgreSQL transaction start timestamps must match.
   Complete totals are
   derived from fully enumerated, limit-plus-one table queries. The collector
   refuses delivery when a limit is exceeded. It hashes only allowlisted row
   fields, normalizes timestamps to UTC with microsecond precision, and
   preserves the original capture time and offset text. Principal credential
   columns never enter the projection.
3. Inject `read_artifact(principal_id, case_id, association_id, sha256, start,
   end)` with those exact authority and snapshot bindings. The adapter
   `bind_snapshot_artifact_reader(connection, artifact_root)` routes the shipped
   range reader's grant and publication query through the caller's active
   snapshot. It refuses a shipped reader bound to a different connection.
   The collector checks that the supplied principal and its grants are present,
   requests all byte ranges, and independently verifies their lengths and
   combined SHA-256. Root identity and database context are checked again before
   staging the observation. The read establishes grant and publication as
   visible in that snapshot. Revocation or publication changes committed
   afterward are outside the observation's authority scope.
4. Call `collect_restore_observation(connection, identity=..., role=...,
   snapshot_id=..., principal_id=..., probe_root=..., read_artifact=...)`. End
   the transaction and close the connection using the caller's lifecycle.
   Then call `complete_restore_observation(collected, checked_out=pool.checkedout)`
   against the same caller-owned pool. Only a closed connection and an observed
   zero check-out count can produce the comparator input.
5. Collect both sides independently with the same projection. Freeze the
   source digest before restore with `observation_sha256(before)`, then use the
   existing authorized backup handoff and `validate_restore` after separately
   collecting the restored side. The snapshot ID is a controller-supplied
   custody label. The controller owns its link to the dump and restore.

Incomplete or ambiguous evidence raises `RestoreObservationError` with a fixed
category and code. A missing grant or a shipped access refusal cannot produce a
successful receipt. The collector also refuses missing endpoints, unreferenced
artifacts, pending publication, partial reads, and mismatched bytes. The
completed observation exposes no row values or artifact payloads.

The shipped reader requires a nonempty half-open range. Zero-length objects
remain unresolved until an authority-bound read seam can independently verify
the empty file. Each call to the shipped reader rescans the complete object.
The collector uses windows of up to 1 MiB and caps the aggregate expected scan
work at the shipped total bundle byte limit. Coverage beyond that budget would
require an authority-bound full-object streaming seam. Root stability,
quiescence, trusted reader injection, and dump/restore custody remain controller
responsibilities. The collector closes its SQL results. The caller owns each
transaction, connection, pool, and artifact root.

## Focused offline verification

```text
python -B -m unittest discover -s tests/contracts/backup -p test_restore_observation.py -v
Ran 11 tests in 0.056s
OK
```

The tests use inert SQL result and filesystem ports, the shipped case reader,
the shipped backup bundle verifier, and the frozen preservation validator.
The autocommit regression uses a real SQLAlchemy logical transaction over an
inert native handle and observes refusal before SQL. Additional tests cover
unsupported driver and isolation options, native handle replacement during SQL,
transaction changes during reads, and a reader bound to a different snapshot.
The suite also tests two collected observations through the comparator, exact
multi-range reads, authority and inventory refusals, size and workload limits,
resource changes, and caller settlement. The first run identified a missing
pool-proxy property in the test cleanup double. The corrected focused run
passed all 11 tests. Actual isolated PostgreSQL collection and restore remain
pending.

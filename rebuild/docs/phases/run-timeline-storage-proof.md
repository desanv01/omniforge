# Authorized run timeline metadata storage binder

`bind_run_timeline_storage` binds a caller-owned, nonconcurrent PostgreSQL
READ COMMITTED connection, exact `PrincipalContext` and fixed nonzero run UUID.
Principal/run UUID values and token digest are snapshotted at binding; no model
identity, connection acquisition or scope snapshot is accepted.

The shipped `bind_run_timeline` positively checks current authority before the
bounded page read and before returning its payload-free projection. Authority
joins current principal/token, case grant and run case, without write privileges
or row locks. Unknown run, missing/rotated token and revoked grant share a fixed
forbidden result. Each invocation checks READ COMMITTED; no isolation changes.

The page statement repeats that authorized gate and obtains its run journal
watermark and event window in one statement snapshot, including an authorized empty
window. It selects only run UUID, event schema/sequence/type/attempt/timestamp and
gate metadata, never payload or scope snapshots. It requests at most `limit + 1`
rows (limit 1–100), fetches one additional bounded sentinel for malformed overfetch,
and refuses cross-run, duplicate/gapped or truncated metadata. Lookahead identifies
has_more; the supplied watermark distinguishes last-event/empty cursors from ahead
cursors. No separate authority-free run lookup discloses another run's existence.

Exact `RunEvent`/`RunEventPage` metadata models are constructed with a fixed empty
payload and passed to the shipped timeline capability. No payload is read or
interpreted. Partial windows and terminal/cleanup labels retain supplied-metadata
semantics, with no durable-completeness, cleanup or run-outcome assertion.

Every acquired query result is explicitly closed once before leaving its stage,
including failure; cleanup failure refuses any result. Caller retains the
connection/transaction, statement timeouts and recovery after failed cleanup.
The binder never explicitly opens, commits, rolls back or closes a connection.
`get_isolation_level()` may itself issue PostgreSQL `SHOW` statements and dialect
bookkeeping on an idle DBAPI connection. This is not a claim of zero driver
housekeeping or transaction-neutral driver internals. The synthetic SQL-shape
proof covers binder statements, not that underlying dialect behavior or a
wall-clock deadline for blocking driver calls.

Focused synthetic SQL-shape/binding tests cover scope, bounds, empty/ahead cursors,
denial/revocation, malformed/foreign pages, token/grant scope, context capture and
result cleanup. They use a fake connection and do not prove PostgreSQL execution,
real concurrent grant visibility or deployment wiring. Initial invocation with the
retained scheduler interpreter stopped during import because SQLAlchemy was absent;
no cases ran. The existing backend interpreter required no install and passed all
8 focused tests in 0.015s, exit 0, on 1 December 2026. The referenced metadata and
watermark columns were checked against the tracked run migration, without SQL
execution. Command from rebuild root in the existing backend environment:
`python -B -m unittest discover -s tests/contracts/investigation -p test_run_timeline_storage.py -v`.
No DB, scheduler, credentials, network, service, install, shared edit or Git.

## Live-connection correction

V1 did not guard SQLAlchemy's still-open but invalidated connection wrapper,
which can otherwise reacquire a DBAPI handle on access. The same binder now
requires `closed is False` and `invalidated is False` before isolation checks,
again before authority execution, and before page execution. Missing, ambiguous
or dead state produces fixed forbidden refusal. Page-result completion followed
by invalidation also blocks the final authority query and any projection return.
The caller must still prevent concurrent connection use; these checkpoints cannot
make an arbitrary driver operation atomic with an external disconnect.

Synthetic cases cover preflight invalidation/closure and invalidation
between isolation, authority/page reads and final recheck. V1 evidence above is
preserved. Main's follow-up review reported no other material blocker before the
one corrected focused invocation: all 10 tests passed in 0.025s, exit 0, on
1 December 2026. No live connection test or runtime operation is implied.

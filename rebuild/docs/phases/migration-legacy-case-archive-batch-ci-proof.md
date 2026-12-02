# Prepared hosted synthetic archive-batch controller

OF-P12-SYNTHETIC-ARCHIVE-BATCH-DRY-RUN-PREP-A controller follow-on, 2 December 2026.
Source and inert evidence only. No PostgreSQL, service, WSL or representative
runtime was executed. Main owns independent review, workflow and exact delivery.
The accepted batch fixture and all shared source are unchanged.

## Fixed hosted scope and pre-migration identity

`tests.integration.operations.run_legacy_case_archive_batch` lazily requires the
delivered `run_backup_restore` driver from `main`. Its CI environment must be
Linux GitHub Actions `postgres-core`, the exact fixed ephemeral loopback URL and
private out-of-checkout parent, the supplied 64-hex service container identifier
and the driver's pinned PostgreSQL image. No fallback configuration, retained
database, alternate service or source discovery exists.

The controller obtains the system identifier through that pinned service socket,
then qualifies the base database with socket identity and a separately guarded TCP
engine. It does not use the driver's older unguarded `prove_same_cluster` engine.
Database name/current role/OID/system identifier/session role and server port
must match. Every selected identity result is closed; the owned connection closes
and the engine's original pool must have zero checkouts before/after disposal.

One fresh random `omniforge_rebuild_backup_src_<16hex>` database is created using
template0. This exact family matches the accepted quiescence helper; it is not
adoption of a prior resource or a backup/restore claim. Its new socket identity
is captured immediately. One context-managed private temporary child contains a
new `artifacts/staging/blobs` root initialized by the trusted driver.

Before the migration child runs, a new guarded TCP engine must positively match
the fresh database's socket identity. The socket identity is repeated before
passing these exact settings to the driver's bounded migration child. Post-migration
a separate guarded engine qualifies that same resource again, pins it through
the shipped ownership fixture and executes exactly one accepted batch drill.
The drill's current/checkout resource qualification supplies the stricter address,
effective-owner/root and per-checkout identity checks before actual application work.

The fixture receipt must identify exactly three synthetic cases, zero checkouts,
`complete=False` and `cutover=not_attested`. Main's accepted fixture assertions
cover genuine single-case publication, pending recovery, exact readers, unchanged
durable row replay, conflict and interrupted later-item admission. This controller
does not replace them with a mocked service success.

## Original-pool diagnostic ownership and interruption

`owned_engine`, `owned_connection` and `_standalone` adopt the reviewed E3 v2
candidate's exact scoped lifecycle pattern. `_OwnedLifecycleLog` is the shipped
sink; no new logger framework or shared-source modification is introduced.
The engine and its **original** pool are bound to the sink before any connection.
Pool-reset, invalidation and disposal failures latch refusal without formatting
exception details. Original-pool checkouts are checked both before and after
disposal, even if SQLAlchemy replaces `engine.pool`. Disposal occurs only while
both original owners remain protected. Logger bindings are structurally restored
after cleanup, with independent one-pass restoration if interruption cut it short.
Cleanup failure prevents clean success.

The standalone command temporarily disables only the psycopg and PostgreSQL
dialect diagnostic channels used by the reviewed pattern, retaining and restoring
their exact prior state. KeyboardInterrupt propagates through the guarded cleanup
as a fresh redacted control exception, then emits fixed cancellation JSON and
exit 130. Ordinary refusal emits fixed qualification/settlement JSON and exit 1.
No raw driver exception, traceback, source text, credentials, connection URL,
private root or child stream is printed. The success receipt is the accepted
fixture's bounded metadata plus explicit owned-database settlement.

This is scoped diagnostic ownership for the selected trusted runtime. It is not
a hard deadline for arbitrary native code, immunity to process kill or a claim
that cleanup can finish after every possible interruption. The migration child
uses the existing driver's fixed subprocess limits and suppressed diagnostic
streams; Main owns service/server logging policy and any outer timeout settlement.

## Settlement and Main integration

After one drill, socket identity must still match. Both guarded original pools
are settled and disposed. The driver's quiescence probe requires no client
sessions in this newly owned database before the temporary child exits. Database
identity and quiescence are repeated immediately before non-FORCE DROP. No retry,
existing resource reuse, forced termination or broad deletion is performed.
On refusal the database remains for the owning disposable CI service teardown;
only this controller's own new temporary child is context-cleaned. Unknown CREATE
acknowledgment is not adopted or force-cleaned. Main must interpret failed/timeout
settlement honestly and retain owning CI evidence.

Main may add a separately reviewed finite step, after existing ephemeral config
and core preparation, with `OMNIFORGE_BACKUP_POSTGRES: ${{ job.services.postgres.id }}`
and a finite three-minute step timeout:

```text
uv run --locked --no-sync python -B -m tests.integration.operations.run_legacy_case_archive_batch
```

No workflow was edited here. The delivered driver, accepted batch API and accepted
fixture are required dependencies; missing or mismatched identity fails closed.
The preparation imports the accepted fixture but never invokes its exercise during
local inert checks. No integration blocker was found.

## Actual inert evidence

Existing pinned phase1 interpreter, sibling PYTHONPATH, bytecode disabled:

```text
python -B -m unittest tests.integration.operations.run_legacy_case_archive_batch.InertTests -v
Ran 4 tests in 0.021s
OK
```

The first and only run passed. Fake lifecycle ports assert fresh allocation,
guarded pre-migration TCP qualification/disposal, socket requalification, migration,
one drill, guarded disposal, quiescence/identity and non-FORCE DROP ordering.
Fake identity results verify bounded reads, result closure and session-role mismatch
refusal. A real SQLAlchemy QueuePool over a fake DBAPI connection exercises actual
reset/invalidation/close failures whose exception `__str__` must never run; the
original pool is settled and logger attributes restored. Injected work/connection
close/engine dispose KeyboardInterrupt paths emit only fixed cancellation JSON,
restore logger states and attempt owned cleanup exactly once.

These tests do not execute real PostgreSQL, real filesystem roots, the migration
child, publisher/reader or full batch drill. No failed test, correction or repeated
suite occurred. Only the two assigned new controller/proof files were created;
no accepted fixture/workflow/shared source, user data, configuration, credentials,
WSL, runtime, network, dependency, Git or canonical coordination change occurred.
Representative runtime acceptance, production legacy migration, unknown state
mapping, storage durability, whole migration/completeness and cutover remain open.

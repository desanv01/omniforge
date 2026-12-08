# Persisted single-owner OIDC binding preparation

Initial preparation: 5 December 2026, source/fake SQL only. Latest scoped evidence:
8 December 2026, actual isolated PostgreSQL16.13 fixture passed as recorded below.
OIDC exchange, session authentication and application mount remain unexecuted.

## Additive schema and retained policy

Migration `0010_owner_oidc_binding` follows the existing
`0009_provider_diagnostics` Alembic head. It adds only segregated
`public.owner_oidc_state` and `public.owner_oidc_history` plus their fixed trigger
functions. No row is seeded. The singleton state references an existing nonzero
principal; no principal, bearer token, credential, grant, enrollment or provider
profile is created. Issuer and opaque subject use bounded ASCII fields and C
collation; repository validation additionally reuses the shipped exact HTTPS
issuer/subject contracts without normalization. Identity mapping is not evidence
that a token, caller or operator was authenticated.

Initial state is active but **disabled**, revision1/epoch0. Every update must
advance both counters by exactly one and retain the owner principal. Active
issuer/subject rotation or policy enable/disable therefore invalidates previous
snapshots. Revocation writes a disabled terminal tombstone and cannot be reversed,
deleted or restarted at revision1. An after-trigger records each committed state
version in immutable history, in the same transaction. History UPDATE/DELETE is
refused; downgrade follows the existing forward-only retention convention.
Functions use a fixed pg_catalog search path and qualified relation/function
names. These schema guards are not protection against a privileged DB admin
replacing schema/triggers or inserting arbitrary history with unrestricted SQL.

This minimal history is not a complete future operator-consent/audit/recovery
protocol. Existing-principal ownership transfer, recovery after terminal revoke,
principal deletion/restore and re-pairing need separate reviewed durable identity
and tombstone/epoch reconciliation. Do not remove the tombstone or bypass a CAS
to implement recovery. Active rotation is supported explicitly; revoked-state
resurrection is deliberately absent.

## Fresh read ABI

```text
policy_reader, binding_reader = bind_owner_reads(
    trusted_engine, expected_owner_principal_id=existing_uuid)
policy_reader.load_current() -> OwnerIdentityPolicy
binding_reader.load_current(owner_principal_id=existing_uuid) -> OwnerBindingSnapshot
```

These satisfy the shipped PR178 `CurrentOwnerPolicy` and `PersistedOwnerBinding`
protocol signatures. Constructors perform no DB or configuration I/O. Every read
uses a new owner-engine checkout and one bounded singleton SELECT joined to the
existing principal. Connections must be live/non-invalidated and READ COMMITTED,
with no transaction already attached on initial read. Liveness is rechecked after
the isolation observation and before execute to prevent invalidated connection
reacquisition. Results are closed, scalar state detached/validated through the
existing contracts, and the checkout must settle before a DTO is returned.

Missing, foreign, malformed, inconsistent or stale connection state returns fixed
refusal without a snapshot. Revoked state is returned only as revoked binding
plus disabled policy, so consumers' existing current/pinned comparisons reject
it. Readers do not cache state. Caller-provided expected IDs cannot expand scope;
the binding adapter refuses a different owner before any query. The existing
bridge's independent policy/binding/policy observations remain responsible for
detecting changes between those calls; two separate reads are not one global
database snapshot or a permanent authority capability.

## Trusted write ABI and unmounted authorization gate

```text
writer = TrustedOwnerBindingWriter(trusted_engine,
    expected_owner_principal_id=existing_uuid)
writer.initialize(issuer=exact_https_identifier, subject=opaque_subject)
writer.compare_update(expected_snapshot, issuer=..., subject=..., enabled=bool)
writer.revoke(expected_snapshot)
```

No established app operator-owner administrative authorization writer was found
in the inspected bridge; it exposes read ports, not such consent. Therefore this
is an **unmounted trusted-assembly repository**, not an operator capability or
auth endpoint. UUIDs, matching DTOs, a class named Trusted, expected snapshots,
and an enabled Boolean do not authenticate or authorize anyone. A future reviewed
operator assembly must authorize and serialize each administrative action using
established app authority before invoking this port. Do not bind it to a raw
request/model record or equate a read/write case grant with owner-enrollment
authority. No authorization callback or caller-shaped verified marker is invented.

Each write owns a transaction, acquires one fixed advisory transaction lock,
positively checks the expected existing principal with a SELECT, and
locks the singleton state with FOR UPDATE. Initialization refuses an existing
head. Updates/revoke compare exact owner/issuer/subject/revision/epoch/active state
and use all corresponding predicates in UPDATE RETURNING. Counter exhaustion,
stale values and revoked expected snapshots refuse before mutation. No result
escapes before commit and checkout settlement.

Any error/control after mutation becomes potentially unconfirmed; the instance
latches further writes without retry. KeyboardInterrupt/SystemExit propagate
after transaction cleanup with the latch preserved. Reconciliation needs fresh
persisted reads and a separately authorized owner decision, not a newly forged
snapshot or automatic reconstruction of the writer to erase uncertainty. History
and new expected revision remain authoritative even if a commit reply was lost.

The injected engine must have hide_parameters=True and echo false/None; it is
borrowed and never disposed here. The owner must also provide trusted driver,
pool/cleanup and server-side logging policy so identity parameters or driver
diagnostics are not echoed externally. Fixed repository errors never format
issuer/subject, IDs, SQL parameters or underlying exceptions. No claim of a
complete server/audit logging qualification is made by these fake checks.

## Actual checks and remaining integration gates

Existing pinned offline CPython environment, bytecode disabled:

```text
python -B -m unittest tests.contracts.identity.test_owner_binding_repository -v
```

**11 tests passed**,0.416 seconds, exit0, one focused run. Fake SQL ports cover
existing-principal initialization, disabled initial state, both fresh adapters,
issuer/subject rotation, revision/epoch advancement, terminal revocation,
reinitialization/stale/foreign/missing denial, exact primitive validation,
invalidated-before/during-isolation and wrong-isolation refusal, inconsistent rows,
commit-reply uncertainty/control latching and settled checkouts. Fixed SQL-shape
assertions cover principal/state locks and full CAS predicates. The migration's
op.execute is mocked: chain, additive constraints, monotonic/history guards and
absence of token/bootstrap/grant SQL are source observations, not executed DDL.

Only the four assigned new paths are created. No existing db.MIGRATION, settings,
app/auth/router, lock, workflow, provider or client file is edited. Existing
`db.MIGRATION` still expects0009; Main must separately advance the approved
expected-head/install/upgrade proof seam before an upgraded0010 installation can
be reported ready by normal app health. This source package does not claim that
existing0009 readiness checks accept0010 automatically. Normal Alembic discovery
gets the new chained migration; actual fresh install and upgrade, existing data/
schema retention, SQL trigger/transaction/lock behavior and live read/commit
semantics require Main's later isolated PostgreSQL proof and independent review.

Owner-operator authorization, recovery/rotation consent, real identity provider
verification, session/application authentication and default mounting remain
separate unexecuted gates. No real DB, Docker, installation, network, account,
secret/credential, WSL, Git or unrelated source operation occurred in this worker.

## 7 December P2 native transaction admission correction

The original 11-test observation above is preserved. Independent review found
that SQLAlchemy's logical transaction and READ COMMITTED observation alone do
not exclude native autocommit: transaction locks could otherwise expire after
each statement. This correction does not alter the migration, repository API,
authorization boundary, CAS predicates, terminal revocation or uncertainty latch.

Each checkout now positively admits the synchronous PostgreSQL psycopg dialect,
its exact psycopg DBAPI module and exact native psycopg.Connection (no async,
alternate driver or subclass admission). The connection must belong to the
supplied engine and share its exact dialect. The pool proxy's driver_connection
and dbapi_connection must identify the same native object; native closed/broken
must be exactly false, and native autocommit must be exactly false. Missing,
unknown or integer-like Boolean states refuse. Engine and connection execution
options may omit isolation_level or specify exact READ COMMITTED; AUTOCOMMIT or
any other explicit value refuses without changing caller options/settings.

The admitted engine, dialect, pool proxy and native object are pinned for that
checkout. They and native non-autocommit/options are rechecked before every
repository statement, after the existing isolation probe, on row observation,
and before leaving the write body for commit. No invalidated connection is
reacquired. Actual driver isolation probes may issue metadata SQL only after
native admission; no application lock or write is issued before that admission.
Unsupported admission errors remain fixed state_unavailable before mutation;
post-mutation failures retain write_unconfirmed latching, settled contexts and
cancellation precedence. This does not claim protection against a trusted owner
concurrently mutating its borrowed connection; exclusive checkout custody remains
required throughout the operation.

The focused fake ports replace only the exact native class symbol during each
test and restore it afterward; no real driver connection is constructed. New
regressions exercise logical READ COMMITTED/in_transaction with actual true,
unknown or non-Boolean native autocommit, ambiguous DBAPI/driver identities,
unsupported driver/dialect, both levels of AUTOCOMMIT options and replacement
during the isolation probe. Rejected writers dispatch zero repository statements,
locks or writes, settle their checkout and do not claim an uncertain mutation.

Later actual proof prerequisites remain Main-owned: independent corrected-source
review; separately approved expected-head/install compatibility beyond existing
0009 and preserved historical assertions; a uniquely owned disposable PostgreSQL
database with the reviewed synchronous psycopg driver, hide_parameters and
qualified redacted client/server logging; migration install/upgrade retention;
actual native autocommit refusal, transaction lock/CAS/history enforcement and
fresh read/commit/rollback settlement. This worker does not perform that proof.

Correction validation: the same pinned CPython 3.11.15 environment and command
above, bytecode disabled, ran once: **13 tests passed in 0.475 seconds, exit 0**.
Original 5 December freeze SHA256 values retained for review chronology:

| File | Original SHA256 |
| --- | --- |
| 0010_owner_oidc_binding.py (unchanged) | c5de59ff1420a164ab327d7047c55a8a777a9bc6d9350bdc40d21a64a1844ddb |
| owner_binding_repository.py | 76ee5d5dc0628a9598b973e618d53fcb899b40464f486353d51553aa3ba2b909 |
| test_owner_binding_repository.py | 91dad112837fb02df2108a61fb84ec98a4ea12509947767c3ca311ab6268d1a3 |
| This proof before correction | 92a27df565a633c4e7682ac61f08b31053c30ae83e63960f70d101f8722c99ef |

## 8 December 0010 privilege/proof preparation

The separately reviewed 7 December native admission fix and its 13 passing fake
tests remain prior evidence. The original 5 December writer used FOR KEY SHARE
on principals; this delta removes that clause because it would require granting
the limited writer UPDATE privilege on unrelated principal state. The fixed
existence SELECT still checks the expected principal. Immediate, nondeferrable
state/history foreign keys resolve a concurrent initial deletion by refusing the
insert, and retain a successfully referenced principal. Advisory/state locks, full
CAS and native non-autocommit admission are unchanged. No principal lifecycle or
owner recovery capability is added.

The history recorder is now SECURITY DEFINER, owned implicitly by the trusted
migration/table owner, with fixed pg_catalog search path, a qualified history
INSERT and exact AFTER ROW state-trigger context. PUBLIC table/function
privileges are revoked. Migration refuses non-owner default ACL grants on the
new tables/functions. No ordinary writer receives history mutation or function
EXECUTE, principal UPDATE, schema CREATE or migration-owner membership. A future
deployment must preserve this role separation; trusted table owners/admins remain
able to alter storage/privileges and are not treated as ordinary API actors.

The separate opt-in source fixture and later Main execution gates are specified
in [oidc-owner-binding-postgres-proof.md](oidc-owner-binding-postgres-proof.md).
No 0009 default, expected-head check, historical workflow or historic test was
changed. Actual PostgreSQL execution remains unperformed by this worker.

This correction's focused offline run passed16 tests in0.339s, exit0. A final
fixture-only INSERT-denial refinement then passed the affected inert discovery/
AST test in0.328s, exit0. The single opt-in PostgreSQL method is discovered but
unexecuted. See the separate proof for exact scope and remaining Main gates.

## Scoped actual PostgreSQL16.13 success, 8 December

Main's corrected isolated execution completed with process exit0 and all seven
synthetic fixture checks passing. The sanitized successful receipt was verified
against SHA256b962b331bd92d7812bec16add5fbe072ed81538e223b8a8ada51bbcc031ebb14.
It records actual server version160013, exact socket/native cluster correlation,
qualification complete with no mismatch categories,0009→0010 and fresh0010
application/repetition, restricted-writer history append and existing-principal
FK/fresh reads, disabled initialization, rotation/stale CAS/observed retained
transaction lock, deliberately injected post-mutation rollback/latch, terminal
revocation, reader/writer/PUBLIC denials and genuine AUTOCOMMIT refusal.

The twenty preceding tables' selected row/schema projections were preserved.
All five initial/final checkout counts were zero, five pools disposed/restored
without lifecycle failure, all68 local CLI process/reader/pipe/handle ledgers
positively resolved, and the owned service was cleanly stopped with PID0, exit0
and no OOM kill. Synthetic databases/data were retained; no erasure or global
process-tree custody is claimed. The first two qualification refusals remain
failed historical observations, not successful migrations or acceptance evidence.

This qualifies the injected repository/migration fixture on that exact disposable
PG16.13 profile. It does not execute the normal installer/default migration or
API health path, enable owner authentication, mount an identity route, authorize
an operator or qualify recovery/production deployment. The normal default and
db.MIGRATION remain0009; Main coordinates their separate reviewed transition.
See the PostgreSQL proof for the seven checks and earlier projection corrections.

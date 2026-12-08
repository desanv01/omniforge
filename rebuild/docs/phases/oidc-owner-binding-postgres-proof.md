# Owner binding 0010 disposable PostgreSQL proof preparation

8 December 2026. **Scoped actual isolated PostgreSQL16.13 proof passed.** Initial
source/fake preparation and two failed qualification windows are retained below;
the subsequent corrected seven-check execution is recorded at the end. Normal
installer/default/health/auth mounting and deployment remain separate gates.

## Finite source delta

- `migrations/versions/0010_owner_oidc_binding.py`: correct transactional history
  append privileges without granting the runtime writer history mutation.
- `services/api/identity/owner_binding_repository.py`: principal existence SELECT
  without the UPDATE privilege needed by FOR KEY SHARE; all reviewed native
  admission, transaction/state locks, CAS and uncertainty handling retained.
- `tests/contracts/identity/test_owner_binding_repository.py`: changed SQL/DDL
  assertions and offline fixture discovery/cleanup regressions.
- `docs/phases/oidc-owner-binding-persistence-proof.md`: preserve prior results
  and record this correction.
- New `tests/integration/core/owner_binding.py`: inject-only PG16 fixture.
- This new proof: explicit assembly, expected-head and actual execution gates.

Verified predecessor SHA256 values, before any edit:

| Path | SHA256 |
| --- | --- |
| 0010 migration | c5de59ff1420a164ab327d7047c55a8a777a9bc6d9350bdc40d21a64a1844ddb |
| Repository | a14534c514633f58b4efc8cf1c7f62039ba59a75e79d4086b09a1c4a7a5a7deb |
| Contract test | 3c3570cc7f930c5be48c2370928db3ad93827cf67e1749e64440ca75a62ab3f0 |
| Previous persistence proof | b957cc175320ac47b1fade7a2d4a5f7c925b527eb2dd0b73f7f322ff7c244bec |

Original 11-test and reviewed 13-test results are retained in the persistence
proof. They do not establish actual SQL privilege/locking correctness.

## Trusted ownership and narrow runtime privileges

Migration creates its two tables and three trigger functions as the trusted
migration role. That role owns the tables and recorder function; it is not an API
or operator-request principal, and ordinary roles must not inherit or SET ROLE to
it. Only `record_owner_oidc_state` is SECURITY DEFINER. Its fixed
`search_path=pg_catalog`, qualified INSERT and exact relation/AFTER/ROW/operation/
argument context prevent a caller-selected relation or SQL input. It accepts no
ordinary SQL parameters and its EXECUTE privilege is revoked from PUBLIC.
Trigger invocation remains attached by the trusted owner at migration time.
Other guard functions remain invoker-rights with PUBLIC execution also revoked.

PUBLIC receives no state/history privileges. The migration refuses any other
non-owner default ACL grants on these new functions/tables. An existing unsafe
default-privilege policy is a deployment refusal, not permission to adopt broader
grants. Only a separately authorized owner may correct that policy before a
changed, reviewed retry. The migration neither creates roles nor alters cluster
membership/default ACLs. Existing superusers/table owners are trusted deployment
authorities; DDL/privilege replacement or owner TRUNCATE is outside this boundary.

The disposable fixture grants only:

| Fixture role | Grants in its exclusively owned upgrade database |
| --- | --- |
| `of_owner_binding_writer_ci` | public schema USAGE; principals SELECT(id); state SELECT, INSERT, UPDATE |
| `of_owner_binding_reader_ci` | public schema USAGE; principals SELECT(id); state SELECT |
| `of_owner_binding_public_ci` | public schema USAGE only; exercises effective PUBLIC defaults |

None receives schema CREATE, history privileges, trigger-function EXECUTE,
principal mutation, ownership or role memberships. No principal/grant bootstrap
is performed by product source; only fixture-owner SQL seeds one synthetic
existing principal with a synthetic token hash before migrating 0009 to0010.

The old principal FOR KEY SHARE required unrelated UPDATE authority. The plain
existence SELECT plus immediate NOT DEFERRABLE NO ACTION foreign keys on state
and history is sufficient for the existing existence/retention policy: initial
concurrent deletion causes FK refusal and rollback, while referenced principals
cannot be deleted. This does not promise token liveness, operator authority or
owner recovery; those are separate bridge/operator gates.

## Explicit opt-in Main assembly

The fixture has no environment/config fallback, engine construction, credentials,
role/database creation, Settings import, application mount or disposal. Inert
unittest discovery finds one method; running it without injection refuses.

Main must reuse the genuine disposable PostgreSQL CI service identity/socket/
cluster guard from `tests/integration/operations/run_backup_restore.py`
(`ci_environment`, `socket_identity`, `prove_same_cluster`, as appropriate), with
all helper-owned engines protected by the shipped lifecycle sink. That controller
is a separate Main-owned change, not supplied or executed by this worker. A mere
database prefix, Boolean release marker or fabricated hosted identity is not a
runtime qualification. Do not point these inputs at a retained/project database.

In that already qualified, exclusively owned PG16 cluster, Main separately
provisions two fresh fixture databases and three NOINHERIT/nonprivileged fixture
roles with no memberships or other authority. The fixed database names are:

```text
omniforge_owner_binding_0010_ci_upgrade
omniforge_owner_binding_0010_ci_fresh
```

Main injects five distinct owned lazy engines/pools into:

```text
Inputs(owner, writer, reader, outsider, fresh_owner, owner_role)
OwnerBindingPostgresProof.inputs = inputs
```

The first four target the upgrade database, the last targets the fresh database;
owner/fresh_owner use the exact same trusted migration role. The other three use
the exact closed fixture roles above. Use reviewed `postgresql+psycopg`, pinned
installed SQLAlchemy/psycopg, READ COMMITTED, actual native autocommit false,
echo false, hide_parameters true, connect_timeout3, statement_timeout5000,
lock_timeout1000, idle_in_transaction_session_timeout5000, bounded pools (at
least two slots on the owner pool; no overflow) and an outer step limit of300s.
Reject connection/config overrides and qualify server/client/audit logging to
avoid raw SQL parameter or exception disclosure. Main's standalone controller
must suppress/restore shared psycopg/dialect/Alembic loggers and capture unittest
streams privately; emit only bounded fixed receipt fields after restoration.

The fixture verifies PG major16, exact database/session/current roles, loopback
socket metadata, the three actual timeouts, native admission, no low-role flags
or memberships, and empty public relations before migration. Same-database
engines must observe the exact owner's held advisory key. Advisory locks are
database scoped, so the fresh database instead observes the exact live owner PID,
backend start and a newly generated transaction-local application marker in
pg_stat_activity. Both correlations must pass; no inferred multi-database lock
claim is made. Main still owns prior service/container/cluster provenance.

Main runs only this opt-in class through a fixed redacted result controller, then
clears the class injection in finally. The fixture borrows engines, closes and
rolls back its checkouts, and restores per-instance logger state; it does not
dispose caller engines, delete databases/roles or promise process-tree cleanup.
Main independently disposes/settles all owned engines and resource custody with
the lifecycle sink still covering disposal. Keep failed resources/evidence under
Main's actual resource policy; this source does not authorize cleanup elsewhere.

## Prepared SQL checks and honest limits

One finite sequential test prepares:

1. Real shipped Alembic revision steps from empty to0009; seed one synthetic
   existing principal; snapshot eighteen original tables plus both0009 diagnostic
   tables, then0009→0010 and repeat the same target without reseeding. Compare
   original row multisets, columns, constraints and indexes. Diagnostic tables
   remain empty in this fixture; it does not replace the historical populated
   journal proof. Existing trigger functions are not modified by0010.
2. A separate empty database upgraded through the full shipped chain to0010 and
   repeated, checking empty history and exact function owner/security/search-path
   and ACL catalogue. This is additive fresh-schema proof, not normal installer
   readiness proof.
3. Genuine native autobegin/non-autocommit, immediate FK refusal for a missing
   principal, repository refusal without principal bootstrap, disabled initial
   state, transactional history append by a writer unable to mutate history,
   both fresh read adapters and referenced-principal deletion refusal.
4. Rotation with exact revisions/epochs/issuer/subject/history, actual held
   advisory transaction lock observed by a separate nonblocking contender during
   the repository operation, release after commit and stale CAS refusal. No
   sleeps, threads or guessed lock-wait timing are used.
5. A deliberate fixture `after_cursor_execute` interruption after a successful
   UPDATE returns rowcount1. Actual transaction rollback must retain prior state
   and history; the old writer must latch write_unconfirmed. A newly constructed
   writer may then revoke from the unchanged snapshot. This interruption is
   injected, not a genuine network/commit-reply fault.
6. Terminal revoked/disabled state, exact three-version history; role-specific
   SQLSTATE42501 denials for history INSERT/UPDATE/DELETE/TRUNCATE, state
   DELETE/TRUNCATE and principal UPDATE; reader/PUBLIC state writes and PUBLIC
   reads denied; direct function calls denied. Owner history UPDATE/DELETE and
   revoked-state update must hit23514 guards. Genuine AUTOCOMMIT OptionEngine
   must show native true and public repository refusal with zero dispatched SQL;
   subsequent normal checkout must still admit native false.

Migration execution uses an injected connection and pinned Alembic's own
`ScriptDirectory._upgrade_revs` revision-step calculation via EnvironmentContext,
as used by installed command.upgrade, without running migrations/env.py (which
reads Settings and creates another engine). Only BASE/HEAD are admitted; an
unknown/ahead/baseless version refuses. This fixture-only use of the pinned
private calculation needs requalification if Alembic changes; it is not a new
product migration command or a claim that the normal install path accepts0010.

Each scope independently attempts rollback and close, retaining both failure
labels without formatting errors; cancellation propagates after cleanup. The
shipped owned-engine/original-pool sink latches swallowed cleanup errors. Initial
and final checkout vectors are retained separately and must equal zero. A final
original20 preservation observation is attempted even after partial failure.
Unknown preservation remains null and failures remain failures. Fixed current
stage, completed checks, cleanup flags/counts and cancellation are metadata only;
no identity, issuer, subject, token, URL, raw SQL, exception or diagnostic parameter
is returned. Receipt acceptance is not deployment/owner authentication evidence.

## Expected-head integration remains separately owned

This package edits neither `services/api/db.py` (MIGRATION0009) nor
`infra/core/migrate.py` (closed0008/0009 targets, HISTORY and DEFAULT0009).
Existing 0009-specific health/core/profile/journal and0008→0009 proof assertions
and workflows remain intact. Do not globally replace0009, silently stamp0010 or
run old0009 health acceptance against a0010 DB and discard its refusal.

After independent review and this separate actual disposable proof, Main can
release one coherent follow-up: admit0010 as a forward target/HISTORY entry,
advance the intended normal default and `db.MIGRATION` together, and prepare
separate0010 installer/upgrade/API-health fixtures. Retain explicit0008→0009
journal workflow/old expected-head proof at their closed historic targets, or
pin them to their accepted source; do not relabel them as0010 evidence. Update
normal app tests only under the explicit new expected-head contract and rerun
the corresponding intended-head CI. No default auth/identity mounting is implied.

## Offline verification

Pinned existing CPython3.11.15 environment, bytecode disabled:

```text
python -B -m unittest tests.contracts.identity.test_owner_binding_repository -v
```

**16 tests passed in0.339s, exit0**, one changed focused suite. This includes the
reviewed native-admission/CAS/uncertainty cases, changed principal/definer ACL DDL
shape, inert fixture discovery (one opt-in method, not executed), AST checks for
no ambient engine/Settings/env/disposal path, independent rollback+close failure
attempts without exception formatting, swallowed original-pool logging failure
latching, separate initial/final checkout evidence, logger restoration and
cancellation-after-cleanup.

After refining prepared INSERT-denial SQL to use VALUES (so missing SELECT
privilege cannot mask an unintended INSERT grant), only the affected inert
discovery/AST test was rerun: **1 passed in0.328s, exit0**. No product source
changed after the16-case run. Both observations are offline/source evidence;
the opt-in PG fixture was not executed, and no actual DDL, privileges, server
version, migration preservation or transaction/lock behavior is accepted yet.

## First actual Main run and admitted bridge correction

Main subsequently executed the exact reviewed private controller once, reaching
real PostgreSQL16.13 and fixture stage `qualification`. Its sanitized receipt
hash was verified as f77c8e831bd32cba171e4afcdf5e4cf89169de48b9fbcf093418f942ca1ef871.
No completed qualification check or migration proof was recorded; original20
preservation is null. All69 local CLI ledgers resolved, all five pools had zero
checkouts and successful disposal/restoration, and the service was positively
exited/PID0/exit0/OOM false. Coarse lifecycle connections_closed/pool_settled were
false because fixture success was never returned; those are not the individual
pool cleanup observations. The failed run stays failed and is not overwritten.

Source inspection identifies a concrete topology error: inet_server_addr() is
the address on which PostgreSQL accepted the server-side socket; a Docker bridge
server need not see127.0.0.1 even when its host publish and native client endpoint
are both strictly loopback. The first run did not expose the failing predicate,
so this is an inferred cause, not an observed server address or proved first
failure. No runtime retry or profile/config/credential read occurred in diagnosis.

Main expressly released this precise source correction. `Inputs` adds optional
`server_address: str='127.0.0.1'`, supplied only by trusted runtime assembly. The
default preserves the non-bridge native loopback admission. Exact canonical
numeric IPv4 is required (no hostname/coercion/unspecified/multicast/broadcast).
All five SQL connection identities must match that exact supplied address;
arbitrary private IPs or an address read from SQL are not authority. The private
controller independently obtains the bridge IPv4 only from the exact current
owned container inspection after unchanged ID/image/label/mount/network/publish
checks. It requires only the admitted `bridge` network and injects that address.
Client URL remains127.0.0.1, published HostIp remains127.0.0.1, and actual socket/
TCP database OID/system-identifier plus native connection correlation remain.

The accepted fixture records bounded fixed qualification stages and fixed
identity mismatch categories (database_and_roles, server_address_pin,
positive_server_port, postgres_major_16, exact_timeouts). Exact trusted Row fields
are detached/typed before comparison; no raw addresses, roles, SQL, exception
text or parameters are emitted. These observations do not weaken prerequisites.
The source-only amendment requires independent review before Main decides any
new actual window; this worker executes no database or Docker operation.

Observed amendment verification: existing patched CPython3.11.15, -B, focused
owner_binding_repository contract suite **17 passed in0.519s, exit0**, one run.
The new pin/mismatch regression exercises five identity comparisons, exact
alternate-private-address refusal, preserved127.0.0.1 default, fixed mismatch
labels/no address reflection and primitive admission without coercion callbacks.
Existing inert discovery still finds exactly one opt-in PostgreSQL method, not
executed. The private controller's three source/fake tests separately passed
in0.313s, exit0; no actual SQL/address/Docker observation is claimed here.

## Exact host-address representation correction

The next Main-owned actual run again stopped before migrations, now with the
single fixed observed qualification refusal `server_address_pin`. Sanitized
the second failed sanitized receipt SHA256
28b923149739e1f45edaf4171be970980ffbd23eaef37894c1500e83dfa14a88 was
verified read-only. All68 CLI ledgers resolved; five pools checkedout0, disposed
and logger-restored; exact service exited/PID0/exit0/OOM false. Both failed runs
remain failed, with original20 preservation null and no completed qualification
or migration checks. No retained profile/config/credential file was read.

The remaining representation defect is the qualification SQL's explicit
inet-to-text cast. Official PostgreSQL16 [network function documentation](https://www.postgresql.org/docs/16/functions-net.html)
specifies that text(inet) includes netmask length, while host(inet) returns the
address without it. Main identified the /32 representation mismatch; the receipt
itself contains only the mismatch category, not the raw server address. Only the
projection changes to `pg_catalog.host(pg_catalog.inet_server_addr())`. No Python
normalization, new accepted address, changed trusted pin, or weaker predicate is
added. A SQL NULL still fails exact primitive row admission; a returned /32 text
still mismatches the independently admitted address-only pin.

Targeted offline delta checks (retained patched CPython3.11.15, -B): SQL AST/shape
plus nullable/masked value denial, and the existing exact-pin/mismatch regression:
**2 passed in0.484s, exit0**, one run. No actual follow-up was performed by this
worker. All identity/ACL/work/default/ownership/no-auth gates remain unchanged;
Main owns independent delta review and any next actual proof.

## Subsequent scoped actual success

After the exact host() source delta was reviewed, Main executed the corrected
injected fixture on the independently owned disposable PostgreSQL16.13 profile.
Process exit was0. The successful sanitized receipt was read-only verified
against SHA256b962b331bd92d7812bec16add5fbe072ed81538e223b8a8ada51bbcc031ebb14.
It records passed_synthetic_postgres_only, version160013, qualification complete,
no qualification refusals and these seven actual completed checks:

| Check | Observed scope |
| --- | --- |
| Native/cluster qualification | Non-autocommit synchronous driver, bounded connections, same actual cluster and two empty fixture databases |
| Upgrade/repeat | Shipped0009→0010, exact prior-table projection preservation and same-target reapplication |
| Fresh/repeat | Empty database through shipped chain to0010 and same-target reapplication |
| Least-privilege persistence | Existing principal/FK, disabled initialization, definer history append by restricted writer, fresh policy and binding reads |
| Rotation/contention/CAS | Exact counters/identity history, retained transaction lock observed by a separate nonblocking contender, lock release and stale CAS refusal |
| Rollback/revocation | Deliberate post-UPDATE fixture interruption, actual rollback/history retention, writer uncertainty latch and terminal disabled tombstone |
| Denials/native refusal | Reader/writer/PUBLIC privilege denials, genuine native AUTOCOMMIT public-writer refusal and final prior-state preservation |

The final original20 preservation observation is true. All five initial and
final checkout counts are zero; each pool was disposed and its logger restored,
with no lifecycle failure or fixture cleanup failure. All68 local CLI ledgers
have positive child exit, reader completion, pipe closure and native-handle
closure. Service disposition is exited/PID0/exit0/OOM false and clean_stopped.
Lifecycle records fixture_passed/connections_closed/pool_settled true, retained
data and no filesystem erasure, readiness promotion or global process-tree claim.

The original18 completion label is historical; the fixture also separately
snapshots both0009 diagnostic tables and the final original20 flag is true.
Those diagnostic tables are empty in this fixture; this does not supersede the
populated historical0008→0009 journal proof. The rollback interruption is
deliberately injected, not an observed network loss or crash. Initial failures
remain failures: the first was opaque qualification refusal; the second exposed
only server_address_pin mismatch. Independent exact bridge binding and SQL
host(inet) projection corrected the topology/representation admission without
changing the trusted address or accepting a broad address range.

Execution used explicit isolated injected engines and shipped Alembic revision
steps, not the normal installer, default migration command, Settings discovery
or API health/auth mount. This is neither a production-data migration nor an
owner/operator authentication/deployment proof. No raw runtime ownership IDs,
private evidence locations, credentials or local absolute paths are published.
Main will deliver the qualified explicit0010 slice, then separately coordinate
normal default/expected-head/install/health acceptance while preserving0009
historical fixtures and evidence.

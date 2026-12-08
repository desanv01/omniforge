# Explicit normal migration and health runtime preparation

8 December2026. Source/fake preparation only. The prior accepted seven-check
PG16.13 proof covers isolated repository/schema semantics; it does not stand in
for executing this new normal-command/env.py and health-handler fixture.

## Coordinated finite scope

Main authorized four existing shared source files after preflight identified
unconditional environment discovery/engine creation in migrations/env.py and
fixed0009 health comparison. The following exact sibling baselines matched
delivery before edits:

| File | Baseline SHA256 |
| --- | --- |
| infra/core/migrate.py | d9abf6797f01fc5a3eb6ac1c9bdeb1f44accd87f9041e1daa85c87df897be332 |
| services/api/db.py | e87bc94278c09f344ca55af0618bfe08ba8a87fd4a49628890777b8005567bcb |
| services/api/app.py | 29a67a0339224bc3b18b47b81fa329f0eebd6738d33514a676410f75bab46b5b |
| migrations/env.py | 3a694123eb1ff515ef629040867ece239d1c94cd48562277cfb5e5f0469f1eb6 |

New paths are this proof, tests/integration/core/owner_binding_install_health.py
and tests/contracts/identity/test_owner_binding_install_health.py. No Settings
model/config field, default schema, provider/auth/operator route, workflow,
dependency, lock, existing database or accepted prior E5 fixture/controller is
changed in this slice. GitHub and actual runtime remain Main-owned.

## Explicit runtime interfaces and resource ownership

```text
migrate.upgrade(target=DEFAULT, *, settings=None, engine=None,
                read_current=None, apply=None)
create_app(settings=None, *, runtime_engine=None,
           expected_migration=MIGRATION, ...existing keyword ports...)
```

DEFAULT and db.MIGRATION remain exact0009. Closed explicit expected schema is
only0009 or0010. Selecting0010 health requires both explicit Settings and the
positively matching runtime engine; it is not an environment/config switch.
Existing absent injection, explicit investigator borrowing and default launcher
behavior remain. No default discovery is added and no settings/global mutation
is used to opt in. Unknown expected schema refuses before engine construction.

The injected engine must be exact synchronous SQLAlchemy Engine with exact
psycopg dialect/DBAPI, exact Settings URL identity, numeric127.0.0.1 and explicit
port, no URL query, hide_parameters true and no echo. Options may omit isolation
or name exact READ COMMITTED. OptionEngine/async/foreign/malformed sources refuse.
Native checkout admission requires exact live SQLAlchemy Connection belonging
to that engine/dialect and same pool proxy driver_connection/dbapi_connection,
exact live psycopg.Connection and native autocommit exactly false. READ COMMITTED
observation must not invalidate, replace or reacquire the proxy/native handle.
Expected native identity is rechecked after probes, migration and health reads.

The migration path refuses partial settings/engine injection and mixing either
with fake read_current/apply callbacks. It opens and owns one engine.begin()
checkout/transaction, probes the current version on that same live connection,
refuses multiple/ahead/unknown revisions, and invokes the shipped Alembic
command.upgrade with Config.attributes carrying the paired runtime and connection.
env.py validates that exact pair, pinned native identity and active transaction,
then uses the supplied connection without closing/disposing it or creating an
engine. The upgrade caller closes its own checkout and never disposes the
caller-owned engine. Commit/rollback/cancellation retain context-manager semantics;
no uncertain commit is silently retried or declared ready.

Without injection, env.py retains the existing Settings.from_env, owned-engine
construction and disposal behavior, including first-error precedence when
migration and disposal both fail. No existing caller has to supply a runtime.

App borrowing admits the same exact engine/settings; an enabled investigator
source, if also supplied, must identify that same engine. App lifespan closes
its own import/stream ports but does not dispose a borrowed runtime engine.
Health uses a short owned checkout, pinned native admission before/after version
read, and the explicit closed expected migration. A missing/foreign/invalidated
runtime refuses safely. Whole-service Health.ready remains Literal false; only
database.ready is qualified by expected head. Artifact readiness, provider and
scheduler unverified states, capabilities and schema remain their shipped
contracts. This seam never authorizes a principal or mounts owner/OIDC endpoints.

## Prepared actual opt-in fixture

Main must separately qualify an exclusively owned disposable PG16.13 service
with the accepted fixed socket/container/cluster controls and positive local
CLI/engine/service settlement, then provision two fresh empty databases named:

```text
omniforge_rebuild_owner_install_upgrade_ci
omniforge_rebuild_owner_install_fresh_ci
```

The fixture accepts only injected Inputs(upgrade_settings, upgrade_engine,
fresh_settings, fresh_engine, cluster). Settings must identify the exact supplied
loopback engines and distinct caller-owned empty artifact directories outside
source. Engines/pools must be distinct, bounded and privacy-qualified by Main.
Main supplies the independently established system identifier; actual current/
session/database identity must match, native admission must pass, public tables
must be absent and exact statement5s/lock1s/idle5s settings observed. Main applies
the already reviewed privacy logging policy and outer work/cleanup bounds before
invoking this fixture. No retained config, environment fallback, engine creation,
service/role/database creation or credential read occurs in the fixture.

One opt-in unittest method is prepared, unexecuted here. It creates only staging/
blobs within the supplied empty owned artifact directories and retains them.
It calls the shipped migrate.upgrade runtime injection (not fake callbacks or a
separate source planner), which runs actual migrations/env.py through normal
Alembic command. It stages:

1. Normal default0009 install, true0009 database readiness and explicit0010 old-
   schema refusal using the real shipped health route handler.
2. One synthetic principal and a20-table ordered row-digest baseline, explicit
   normal0010 upgrade/repeat and true0010 core health; default0009 health and
   default migration refuse the now-ahead schema rather than downgrade/stamp.
3. Fresh0010 normal install/repeat in the second database, true explicit0010
   database/artifact health, empty owner state/history and no identity seed.
4. Final prior20 row-preservation observation, independent checkout settlement,
   original-pool lifecycle logging latch and restored logger state, even after
   partial failure/cancellation.

This fixture calls the actual FastAPI health route endpoint directly. It does
not serve HTTP, run an ASGI client/lifespan or activate import/background work;
HTTP/ASGI lifespan validation can be a distinct Main gate. It asserts no
investigator-answer route is mounted without injection, provider/scheduler stay
unverified and whole-service ready stays false. No operator/OIDC mount exists.
The borrowed engines, fixture databases/artifact roots and service remain under
Main's disposal/retention control; the fixture never closes/disposes caller-owned
engines or erases roots/databases. Initial/final checkout vectors, preservation,
fixed stage/completed-check names, cleanup failures and logger restoration are
metadata only, never raw SQL/Settings/URL/IDs/principal data or exception details.

The previous populated historical0008→0009 journal and authority9 proofs keep
their closed0009 installation/identity/role semantics. The source-head admission
already reviewed for authority9 still plans only nine migrations. This opt-in
slice does not advance its runtime target or silently reinterpret past evidence.

## Offline verification

Initial focused run stalled before the first test completed, during Windows
asyncio event-loop socketpair setup. The two exact owned test interpreter
processes were positively identified and stopped after command/executable scope
revalidation; the session returned exit1. No project server/DB/ASGI work was
reached by that mocked-lifespan test. One8-second faulthandler diagnostic also
exited1 and located socket.accept in asyncio's Windows self-pipe setup. Neither
attempt is recorded as a passed test. The mocked coroutine was then driven
synchronously, following the existing inert mount tests, with all awaited ports
immediate fakes and refusal on unexpected suspension. No production correction
was inferred from that host loop-setup limitation.

The corrected bounded focused run (30-second diagnostic cap, bytecode disabled)
passed **36 tests in2.516s, exit0**:11 new install/health contracts,10 explicit
migration/source-graph checks,6 unchanged historic staged-migration checks,
1 unchanged legacy migration-engine settlement test and8 unchanged investigator
mount/borrowed ownership checks. It exercised actual env.py code through a
mocked Alembic command boundary and fake driver/checkouts, with lazy real engines
only; no actual DBAPI connection, configuration read or migration SQL occurred.
It proves malformed/foreign runtime refusal, exact native/non-autocommit identity,
closed policy/default behavior, current-version refusal, same borrowed connection,
no second engine/env discovery, owned checkout closure, unchanged old disposal,
borrowed app-lifespan ownership and cancellation propagation. One actual opt-in
integration method is discovered, not executed. This is the only corrected full
focused run; no unchanged retry was performed.

Final read-only dependent-roster check confirms run_core_upgrade.check_sources
pins migrate.py, migrations/env.py and services/api/db.py and insists on a closed
migration-file roster; the delivered explicit0010 roster already includes0010.
The sibling still has earlier delivery-era pins. Main owns the transitive core/
ENOSPC and eventual app/source-pin refresh against these reviewed exact bytes;
those runner files and workflows were not edited. New shared source also changes
prior private E5 source-closure pins; old successful evidence remains bound to
the exact executed old source, not silently extended to this seam.

Actual normal0010 install/health proof is prepared, not executed. Main owns
independent review, intended-head CI, source-pin reconciliation and any actual
disposable window. Public API schema/default readiness and historical0009 runtime
are not promoted by the offline result.

# Explicit owner-binding 0010 migration target preparation

8 December 2026, human resumed after pause. Source/offline graph and fake ports
only; no database, configuration, installation, identity mount or Git operation.

## Scope and preserved defaults

The sibling and delivered `infra/core/migrate.py` matched SHA256
6866065f27c0b05df1399fd1c46382c208f4853561ebf49c4548e82b83cd0d18
before editing. This slice adds only `OWNER_BINDING='0010_owner_oidc_binding'`
to its closed TARGETS and ordered HISTORY, plus this proof and a new focused
contract test. The module/CLI documentation makes opt-in behavior explicit.

`DEFAULT` remains JOURNAL0009 and `services/api/db.py` still expects0009.
No historical journal/core fixture, active app/auth source, workflow, Settings,
installed config, controller or accepted six-file schema/privilege/fixture package
is edited. The old0008→0009 proof retains its exact test source and target.

Explicit prepared command, requiring Main's later isolated actual release:

```text
python -m infra.core.migrate --target 0010_owner_oidc_binding
```

The normal command's existing Settings/environment/engine ownership path is
retained; this task does not execute it. It requires an explicitly configured
disposable database for actual proof, never an old retained configuration.

Empty→0010 and0009→0010 delegate the exact target once to Alembic. Repeating0010
also delegates once; Alembic's source revision planner produces no migration
steps, so no seed or custom replay is added. Unknown/ahead heads refuse. Once a
database is0010, old explicit0008/0009 targets and the implicit0009 default refuse
instead of downgrading or silently reporting success. Invalid target forms fail
before configuration/current-version/application I/O. Apply failures propagate
without retry or a completion marker.

## Offline evidence

Existing retained patched CPython3.11.15 environment, bytecode disabled:

```text
python -B -m unittest tests.contracts.identity.test_owner_binding_migrate tests.contracts.profiles.test_diagnostic_journal_contract.StagedMigrationTests -v
```

**14 tests passed in0.246s, exit0**, one focused run: eight new tests and six
unchanged historical staged migration tests. Source graph checks use the
installed pinned Alembic planner; no env.py, migration upgrade function/DDL,
Settings/current configuration read or actual connection is executed. The
actual Alembic command boundary is mocked and receives the exact Config/source
location/0010 target once. Fresh/upgrade/repeat step assertions establish source
wiring, not applied schema, privilege enforcement or live idempotence.

## Subsequent actual isolated schema qualification

8 December 2026: Main's corrected isolated PostgreSQL16.13 execution passed all
seven synthetic fixture checks with process exit0. The sanitized successful
receipt was verified against SHA256
b962b331bd92d7812bec16add5fbe072ed81538e223b8a8ada51bbcc031ebb14.
Actual0009→0010, fresh0010 and same-target reapplication passed, along with
restricted-role persistence/history/FK/fresh reads, rotation/lock/stale CAS,
injected rollback/latch/terminal revocation and privilege/native AUTOCOMMIT
denials. The prior twenty tables' selected row/schema projections were preserved.

All five checkout vectors were zero before/after, all five pools disposed and
loggers restored without lifecycle failure,68 local CLI physical ledgers resolved
and the service cleanly stopped with PID0, exit0 and no OOM kill. Prior two
qualification failures remain retained failed evidence; the successful source
uses the independent exact bridge-address pin and SQL host(inet) representation.

This actual run used isolated injected engines and the fixture's shipped Alembic
revision-step seam. It did not run the normal installer or the command above
through Settings/default migration/health, nor any identity/auth mount. Explicit
target dispatch/CLI behavior remains supported by the14 offline checks; actual
schema/role/transaction semantics are the separate seven-check PG16.13 result.

## Next small integration boundary

The separately frozen private actual controller pins `infra/core/migrate.py` in
its49-file source closure. It will correctly refuse the changed sibling until
Main coordinates a reviewed pin refresh or runs it against the original exact
accepted source snapshot. Do not alter that frozen pin in parallel, weaken source
verification, or interpret the refusal as PostgreSQL failure. The six accepted
schema/repository/fixture/proof hashes remain unchanged by this slice.

That pin refresh was subsequently coordinated for the actual isolated execution
above. This evidence-only update changes no controller/source pins or runtime
behavior; a future execution against changed proof leaves still requires normal
reviewed source-pin reconciliation. No unchanged replay is requested here.

This opt-in target does not make an actual0010 installation ready in the normal
API: db.MIGRATION and the install/default target remain0009. Following independent
review and actual isolated0009→0010/fresh/repeat/role/rollback proof, release one
coherent follow-up that advances normal migrate.DEFAULT and db.MIGRATION to0010,
adds actual0010 normal install/upgrade/health acceptance and updates only tests
whose contract is the normal current head. Preserve the explicit0008/0009 journal
job and historical evidence at their closed targets/source; do not blanket replace
0009 assertions, silently stamp0010 or treat old health refusal as acceptance.
Main alone owns that follow-up, controller activation, GitHub and final release.

## Historical authority9 source-graph compatibility

Main identified a concrete CI prerequisite: the authority9 disposable runner
previously required its source graph head to equal its runtime target0009. Its
sibling and delivered baseline matched SHA256
1f3e6918b21de4dd21394f5b3db9739c4a424f97e555cdf282f2077aaeb031ad.
The narrow reviewed-source gate now admits either the historical single0009
head or exactly the single0010_owner_oidc_binding head with0009 as its direct
single-string parent and no dependency edge. Unknown heads, extra heads/branches,
unknown/tuple/extra parents and added dependency edges refuse before migration.

This changes only source-graph qualification in
`tests/integration/core/worker_authority_ci.py`. Its MIGRATION remains0009,
EnvironmentContext destination and planner still explicitly target0009, and all
runtime role/profile/identity/authority assertions and configuration remain.
It does not run0010 in that historical job or reinterpret its existing proof.
The normal db.MIGRATION/default0009 and all workflows remain unchanged. A search
of sibling Python source for get_heads/get_current_head found no other equivalent
head gate. The frozen actual controller/fixture/schema artifacts were not edited
for this gate correction; future source-pin synchronization remains Main-owned.

Focused offline graph/fake checks plus the unchanged historical staged migration
class: **16 passed in0.139s, exit0**, one run. Installed Alembic's actual shipped
graph is admitted, its planned authority9 fresh steps equal the first nine
revisions and exclude0010, and same-target0009 plans zero steps. Synthetic graph
regressions reject unknown/branched heads, tuple/multiple/wrong parents and a
dependency edge. These are source-only compatibility checks, not a new authority
SQL execution. Main owns intended-head CI and delivery.

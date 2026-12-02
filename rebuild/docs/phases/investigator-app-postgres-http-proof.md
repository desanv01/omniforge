# Prepared explicit investigator app PostgreSQL/HTTP proof

Assignment: actual PostgreSQL + hosted Linux ASGI proof preparation, 2 December
2026. Source-only release; Main owns independent review and actual execution.

## Provisional dependency pins

Main supplied these exact Phase1 freezes, awaiting independent mount acceptance:

- `services/api/app.py`: SHA-256
  `8b859edea9c637a884a2102edd6e7fef32ff085624341a325e3a86d8b0969e20`.
- `services/api/providers/case_answer_resolver.py`: SHA-256
  `b8ffadb1edcb2c8000bd8cec5e0b1e618d44be2c6a86beadf99d7edcd8d1cc08`.

The fixture targets `create_app(settings=..., investigator_resolver=...)` and
`resolver.application_sources()` from those freezes. These are provisional
execution dependencies, not acceptance of their app wiring. The request adapter
and current authority/search composition must also be available at Main's
reviewed integration head. Listing is not assumed available or exercised.

## Explicit future runtime contract

`tests/integration/core/investigator_app_http.py` exposes only
`InvestigatorAppHttpCoreProof(unittest.TestCase)`. It has no CLI/standalone runner,
config/environment/token discovery, engine construction or import-time app/DB/
file operation. Main must inject the class's dedicated migrated `engine`; an
optional class `artifact_root` is the parent of a new private per-test temporary
tree. Actual TestClient/lifespan/SQL/file execution belongs to hosted Linux after
the dependencies and this source pass independent review.

The borrowed engine must satisfy the provisional real mount's explicit contract:
actual SQLAlchemy psycopg/PostgreSQL Engine, loopback `127.0.0.1` URL with explicit
port and no URL query, supported isolated rebuild database, hidden parameters,
echo disabled, QueuePool size 5/max overflow 3/pre-ping enabled and READ COMMITTED.
The fixture verifies the current `MIGRATION` before seeding. It constructs Settings
only from the already owner-injected engine URL and its own private artifact root;
that URL is never emitted. No database password is read from files/environment.
Main must supply bounded connection/statement/lock timeouts through its engine.

App-module bootstrap is delayed until an executed test's client context and
`Settings.from_env` is patched to return None first. `engine_for` is then patched
to reject any new app engine. Enabled mode passes the exact resolver-owned
engine/root to the actual app factory, with no dependency overrides or fake
authentication. Absent/default mode has no resolver/settings/engine. Explicit
disabled mode has only a disabled exact resolver. TestClient is in-process; no
ASGI listener or real provider is started.

## Synthetic scope and preservation

Each test creates fresh fixed-within-test synthetic identities: a write-granted
owner, a read-granted reader, an outsider with a grant only to a foreign case,
primary/foreign cases, and one exact owner-bound enrolled profile. Profile setup
uses the existing append-only repository and enrollment rules: unconfigured
revision 1, pending synthetic enrollment, bound disabled revision 2, attached
enrollment and enabled revision 3. The credential reference is metadata only;
no OS credential or real enrollment/store operation exists.

Three new artifacts/associations cover committed selected, pending same-case and
committed foreign-case evidence. Files contain synthetic UTF-8 text and fresh
UUID suffixes under new exclusive digest filenames in the fixture's private tree.
The actual search path must perform the existing verified whole-byte/hash reader
and persisted selection authority checks; no reader or profile binder is mocked.

Before writes, the fixture snapshots original row multisets and schema using
`worker_authority.snapshot/schema_projection`. After setup it records the exact
ready snapshot. Cleanup checks original inclusion, unchanged schema/migration,
exact ready rows and the complete byte-for-byte owned file/directory manifest.
No baseline row/file is deleted or altered. All new synthetic rows intentionally
remain for Main's disposable-database inspection; only the private temporary
tree is cleaned. The revocation test restores only its newly seeded owner grant,
even if failure occurs after DELETE commit but before callback receipt logging.
Pool checked-out count must be zero after every HTTP response and client exit.

## Four prepared cases

1. Default absent route returns fixed 404/no-store; explicitly disabled resolver
   returns fixed unavailable/private no-store. Both dispatch zero fake provider
   calls and perform no fake secret lookup.
2. Explicit mount authenticates the synthetic bearer through actual PostgreSQL,
   loads the exact current investigator-purpose profile/write grant/enrollment,
   resolves committed selected metadata and completes a real verified multibyte
   search. The only model transport is scripted; the second scripted round sees
   candidate metadata and returns insufficient_data without citations. Assertions
   cover exact case/revision, multibyte bounds, total matches, candidate-only
   coverage, usage/tool charge, redaction and checked-in connections at both
   fake-secret lookup and fake-provider dispatch.
3. Stale case revision conflicts, while foreign/missing case, outsider missing
   grant, reader-only grant, foreign/pending/missing association deny with fixed
   not_found before provider/store dispatch. Current investigator write and
   same-owner enrollment requirements are preserved, not inferred from read grants.
4. A scripted-provider callback commits deletion of the exact new owner grant
   after producing one response and before returning it to the answer loop. It
   asserts zero checkouts before mutation and exact DELETE rowcount 1. Fresh
   answer/route authority must refuse publication with fixed 404, no answer and
   one scripted dispatch/secret lookup. SQL then confirms grant count 0; finally
   only that prior exact write grant is restored. This is committed callback
   interleaving evidence, not a timing assumption or mocked grant decision.

Every client context patches `DeepSeekHTTPS.complete` to fail if invoked and
asserts it was never called. Owner engine disposal is patched to fail and must
not be called by shutdown; enabled app.state.engine must be exactly the injected
engine. Synthetic SecretValue buffers must be cleared after answer execution.
Fixed errors include request-ID correlation/empty details and no private text,
root, credential reference or synthetic raw bearer. Success responses omit raw
evidence text and return only the reviewed answer/usage projection.

## Actual source-only evidence

Only AST parsing/static enumeration was executed using the existing interpreter
with `-B`. Result: **syntax_ok, ast_test_methods=4,
fixture_not_imported_or_executed, process exit 0**. The checker also confirms no
top-level `if` runner. It did not import the fixture, instantiate the class,
invoke setUp, construct Settings/app/TestClient, create files or execute SQL.

No PostgreSQL, ASGI app/lifespan, provider or HTTP test has run for this fixture.
Prepared assertions are not passing runtime evidence. Main must independently
review it, accept the provisional mount, arrange the exact engine contract, and
execute the four cases in its separately owned hosted proof window.

Only the two new assigned paths changed. Existing app/router/adapter/resolver,
settings/schema/generated files, workflows and other owners' source were read
only. No database/provider/credential/network/ASGI service/WSL/install or Git
operation occurred during preparation. No whole normal-app or live-provider
acceptance is claimed.

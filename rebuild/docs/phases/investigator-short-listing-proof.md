# Short investigator listing observations

Source candidate with fake-pool evidence only. Main owns independent acceptance, normal application mounting, actual database/provider proof and Git delivery. No app, route, schema, other shared module, engine factory, SDK, settings, credential, provider or transport configuration changes occur. No real database, file acquisition, network, provider, WSL, runtime service, install or Git operation occurred.

## Exact baseline check

Before editing, sibling and delivery copies matched byte-for-byte by SHA256:

- `services/api/providers/case_investigator.py`: `5528872004fe3e192f038c2eeca57f40b2aab482179e3f27010ca4e199e23198`.
- `services/api/investigator_artifacts.py`: `1d6ceeed15682072834bee9cd7eb13d064f3934d4abe57a9011035f46f524ad4`.

No off-candidate source conflict was found. This task changes those two named sibling product files and adds only its named contract test and this proof. Delivery files are untouched by the worker.

## Additive owner-supplied interface

`case_answer(..., listing_engine=None)` adds an explicit short-listing choice when `include_artifacts=True`. Existing `connection=` behavior remains an explicit borrowed, non-concurrent READ COMMITTED connection; it is never closed or committed by composition. Supplying both connection and listing engine refuses before store/model dispatch. With search enabled too, `listing_engine is search_engine` is required. The existing borrowed listing-plus-search identity rule is retained. No engine is obtained from defaults/configuration or inferred from a model/request field.

`services.api.investigator_artifacts.bind_artifact_list_engine(engine, principal, case_id)` returns frozen `ShortArtifactListing(case_id, execute, authorize)`. The principal must be the exact shipped PrincipalContext with detached positive UUID and exact token digest; case is a detached positive UUID. The engine is supplied by the trusted owner and must expose connect. Binding itself performs no SQL or checkout.

`authorize()` uses one fresh short checkout to observe the shipped current-token/case-grant AUTHORITY_SQL and returns a boolean only after all acquired results and the connection have settled. Wrong engine provenance, closed/invalidated wrapper, invalidation by isolation inspection, non-READ-COMMITTED state, missing/revoked grant, mismatched principal/case/token, SQL or cleanup uncertainty returns False. Each connection's exact `connection.engine is engine` provenance is checked. A digest is a bound current-scope check, not a secret-store credential or permission to execute a provider.

`execute(arguments)` uses one new short checkout and delegates to the **existing** borrowed `bind_artifact_list`. It therefore retains current authority before reading and releasing the page, same-case committed metadata selection, exact stable ordering, bounded page validation, scoped cursor encoding, missing-anchor refusal and cursor/error semantics. The owned wrapper tracks and closes every result it acquires, then releases the connection before a page reaches the caller. It never commits, disposes the caller engine or changes isolation/transaction settings. A closing error withholds the page. Errors are newly fixed ArtifactListError values raised outside the originating exception handler: forbidden, reader_failed, invalid_arguments or existing invalid-page codes, without raw driver text or parameter/context chains. It never substitutes an empty page for refused access.

Read/grant freshness is a bounded point-in-time observation, not a perpetual lease. Expiry/revocation is enforced through current token/grant observations and the caller's existing current profile/cancellation policy; this task invents no independent wall-clock lease or permission field. For the new path, composition wraps the supplied profile authorizer with the short listing's fresh authority callback before provider dispatch. Thus read-only case listing permission alone cannot replace provider-profile execution authority. With search also enabled, the unchanged fresh search authority remains layered over that profile/listing authorization, and both observations release their connections before dispatch.

The supplied owner remains responsible for finite DB/lock/statement/connection bounds, engine lifecycle/pool privacy, trusted READ COMMITTED PostgreSQL endpoint, original profile authority, authenticated principal, selected case and cancellation/deadline policy. This helper owns only each local connection/result lifetime. It does not extend provider execution, grant access to secrets, create citation locations, admit evidence bytes or change search selection, authority or cursor implementation. Search and listing candidates still do not become citation authority.

## Actual focused evidence

On 2 December 2026 the pinned installed interpreter ran once:

`-B -m unittest -f tests.contracts.providers.test_investigator_short_listing -v`

**23 passed in 0.142 seconds**, exit 0, no retry. The new module imports the existing inert CaseInvestigatorTests builder; unittest also discovers its fifteen existing compatibility cases, alongside eight new short-listing cases. This inclusion checks preservation of borrowed listing, search composition, scope, cancellation and no-citation behavior. All ports remain synthetic; no live provider or secret backend participates.

The eight new cases exercise actual shipped listing/answer composition over an explicit fake non-concurrent pool, real DTOs and scripted transport. They assert fresh per-operation checkouts, exact engine provenance, READ COMMITTED/live-state guards, zero checkouts at page return and every scripted secret-store/provider dispatch, and closure of every tracked result. They cover same-engine combined search/listing; borrowed compatibility; ambiguous or cross-engine denial; current token rotation, revoked/missing scope, expired supplied profile authority; revocation during page reading; valid multi-page cursor continuity, foreign cursor and disappeared anchor refusal; bounded invalid arguments; and driver/result-close/connection-close failures without a page or private error text. Every fake checkout settles even on those failures, and no caller commit/engine disposal is available.

Actual PostgreSQL connection reset behavior, lock races, real pool-error logging, real store/provider resources and normal HTTP mount are not established here. Main must integrate the explicit engine path with an owned bounded engine and the separately reviewed investigator profile purpose; a disabled or revoked provider profile remains a refusal even if a case grant permits reading metadata. The new path removes listing checkouts from provider dispatch only; it cannot settle a separate resource retained by an outer caller.

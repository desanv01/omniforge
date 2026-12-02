# Explicit persisted investigator resolver

Assignment: OF-P03-PERSISTED-INVESTIGATOR-RESOLVER-A, corrected Main release on
2 December 2026. Exactly three new sibling files; existing reviewed router,
authority candidate, application and settings remain unchanged.

## Explicit policy and request scope

`InvestigatorResolver` is disabled by default. Enabling requires an exact trusted
`InvestigatorProfilePin`: one fixed nonzero case UUID, fixed profile UUID, expected
persisted profile revision and validated narrow `Budget`. The factory copies the
pin/budget and requires explicitly supplied engine, absolute evidence root,
store and transport. No config, profile selection, credentials or fallback is
discovered. Invalid enabled dependencies fail with a fixed error.

The concrete context-manager entry is
`resolve_authorized(principal, case_id, AnswerRequest, *, raw_bearer)`.
There is deliberately no digest-only resolve fallback. A separate future adapter
must pass the authenticated raw bearer explicitly during its request lifetime.
Before any persisted/request-policy observation, the resolver checks its UTF-8
SHA-256 against the exact supplied `PrincipalContext.token_digest` with
constant-time digest comparison. Then it validates copied identity, fixed policy
case and the existing closed request. Raw bearer is never put in resolver repr,
admission repr, SQL parameters, messages or outputs. Only its hash reaches the
existing authentication SQL. It is held in request-local private state while
fresh checks need it; finally that reference is cleared, the generator argument
is cleared and escaped callbacks become inactive. No global/token cache is added.
No secure erasure of immutable Python strings or caller-owned references is claimed.

## Persisted current authority and resource ownership

Each admission/fresh callback uses a short owned `engine.begin()` observation and
the shipped `load_profile_conn(..., Purpose.EXECUTE_INVESTIGATOR, ...)` on that
same connection with the exact raw bearer, policy profile/revision and budget.
Its current principal authentication, write grant, profile enabled/current
revision, same-owner attached enrollment, caps and same-purpose constraints are
not weakened. No diagnostic-purpose substitution occurs.

The observation reads persisted `Case` using the existing case query and the
shipped authorized `SELECTION_SQL`, with bounded fetch count. It requires the
complete exact requested UUID set, same case, committed publication, strict
positive revision, lowercase SHA-256 and 1–128 KiB declared size; at most the
existing request's 32 selected items and 1 MiB total. Empty explicit selection
requires the authorized empty gate row. Stale case revision returns conflict.
Case/selection/profile observations form an internal comparison pin for later
fresh callbacks. The existing mutable Case DTO exposed to the consumer is a
detached copy, not this internal pin.

Connections must be open, non-invalidated and READ COMMITTED. Invalidation is
checked before the isolation getter can reconnect, after it, before each owned
SQL observation and after selection. Owned results close. Successful read-only
observation transactions finish and return their connections before yielding an
admission or returning a fresh-authority result. Existing profile SQL uses share/
advisory transaction locks; these are released by transaction settlement. The
resolver never yields a connection, disposes the owner engine or keeps a checkout
across provider/store dispatch. SQLAlchemy's isolation getter can issue SHOW and
perform idle observation transaction cleanup; short transaction commits/rollbacks
are lifecycle operations, not a claim of zero SQL or no transaction settlement.

Fresh callbacks compare the full case, exact selected metadata and same-purpose
BoundProfile against the original observation. Token rotation, revoked writer
grant, profile revision/enabled/caps/enrollment changes and case/selection changes
deny. Callback exceptions deny. Candidate profile values must also equal the pin.

No current admitted production range provenance is available in this slice, so
`ReadOnlyContext.locations` is always empty. The existing verified reader is bound
to the same owner engine/root/principal/case, guarded by fresh checks before and
after any trusted callback use; it grants no answer locations. The answer loop
cannot dispatch a model range/citation merely from search or selected metadata.
Search uses the existing reviewed case composition and selected metadata. Listing
is explicitly unavailable: `include_artifacts=True` fails before observations or
store/provider work. No borrowed listing connection is supplied, and the pending
separate listing-engine adaptation is not treated as shipped.

## Actual focused evidence

Existing interpreter, bytecode disabled:

```text
python -B -m unittest tests.contracts.providers.test_case_answer_resolver -v
```

Initial focused run: 10 passed in 0.078s. Added lifecycle guarding/regression:
10 passed in 0.112s. Added detached mutable-case pin/regression: final exact
focused source **10 passed in 0.079 seconds, exit 0**. No unchanged failure retry
or broader suite execution occurred.

Tests use actual investigator profile/repository/authentication/enrollment logic
over synthetic SQL connections, fake transactions/store/transport and synthetic
reader ports. They prove successful fake transaction commits with SELECT-only
statements and unchanged persisted fake rows; exact identity/selection/policy;
invalid raw bearer consistency before persisted operations; disabled/listing
fail-closed; missing/read-only/revoked grants; case/profile revision conflict;
disabled profile and incomplete/foreign enrollment; selection publication/foreign
ID/hash/type/size checks; token rotation and fresh comparison changes; factory pin
copy and no budget widening; invalidation before isolation and before next SQL;
reader scoping and escaped callback expiry; mutation-safe internal case pin.

Two tests invoke actual `case_answer` (including search mode) and assert zero
checkouts at every fake provider dispatch; default mode also checks all previous
observation connections are closed. All observation checkouts return to zero.
No real PostgreSQL, file reader, provider, OS secret or external IO was used.

## Handoff and limits

This adds a concrete resolver callable, not an app mount or a completed FastAPI
adapter. The existing router still lacks the explicit raw-bearer handoff; the
future adapter must bind it per request and supply an owner-approved profile pin.
No existing API, profile policy, setting, generated/schema source or unowned path
was edited. No database/runtime/WSL, provider/network/target, credential acquisition,
installation or Git operation occurred. Main owns exact independent review, the
request adapter, later listing integration, CI and actual application proof.

Fresh checks remain observations, not an atomic revocation lease; synchronous
callbacks cannot be interrupted while running. Owner must supply appropriately
bounded DB connection/statement timeouts and trusted store/transport. No real
profile enrollment, provider feature support or production end-to-end acceptance
is claimed by these fake-port tests.

# Request-scoped investigator authentication adapter

Assignment: OF-P03-REQUEST-SCOPED-INVESTIGATOR-ADAPTER-A, 2 December 2026.

## Delivered seam

The existing unmounted router now accepts exact `CaseAnswerRequestScope` results
from its authentication dependency. Each scope carries only an authenticated
`PrincipalContext` and hidden request-local resolver callable. The router copies
the principal and creates local bindings for that invocation. Its existing
generic `CaseAnswerBindings(principal, resolve)` mode remains unchanged; no static
resolver fallback is used when a request scope is supplied.

`case_answer_request_adapter.build_request_bindings(resolver, *, principal)`
requires the exact reviewed `InvestigatorResolver` and an explicit existing
current-authenticated-principal dependency. The owner must already have selected
the resolver's server-side per-case profile/revision/budget policy and dependencies.
The factory returns bindings for the existing router; it never mounts an app,
discovers settings, chooses a profile or authenticates an identity from an input
UUID. A disabled resolver remains fail-closed without SQL/store/provider dispatch.

The async generator dependency uses FastAPI's existing `HTTPBearer` dependency
with `auto_error=False` and independently obtains the current authenticated
principal from the owner-supplied dependency. It requires bounded Bearer material,
exact principal context and a constant-time match between the computed bearer
digest and that context. Header/body-supplied identity or profile values cannot
substitute for this independently authenticated principal. The raw bearer is
read directly from the credentials object, not through reflection or inspection.

Only the per-request resolver closure owns the raw string reference and passes it
explicitly to the exact persisted resolver. That resolver repeats digest
consistency and current same-purpose persisted authentication/grant/profile/
enrollment checks. Scopes reject a different principal and reject use after their
dependency lifetime ends. Generator cleanup marks the scope inactive and clears
local bearer/credentials/current references on success, validation failure or
resolver failure. No token fields are added to DTOs, repr, messages, errors or
bindings; no global cache, ContextVar, platform or configuration fallback exists.
Caller/framework-owned credential objects remain within their request lifetime;
secure erasure of immutable Python strings is not claimed.

The adapter exits the persisted resolver context before rethrowing failures from
the route's own validation/final-authority checks. This preserves fixed HTTP
classification and performs resolver cleanup without changing its frozen source.
The route still performs its fresh authority checks, bounded/redacted projection
and final authority check before returning private/no-store output. No new read
location, citation or candidate admission is introduced. Listing remains subject
to the exact persisted resolver's unavailable gate; pending listing work is not
implicitly integrated.

## Focused executed evidence

Existing interpreter, bytecode disabled:

```text
python -B -m unittest tests.contracts.providers.test_case_answer_request_adapter tests.contracts.providers.test_case_answer_route -v
```

Initial run: 18 tests, one failure (post-provider revocation returned 503 rather
than 404 because a route exception crossed the resolver context). Corrected only
the adapter's context-exit error propagation. Final exact source: **18 tests
passed in 0.882 seconds, exit 0**. Eight new adapter tests and all ten unchanged
generic-router contract tests ran together. No unrelated suite was executed.

The socket-free in-memory ASGI harness drives actual FastAPI request/dependency
handling, including HTTPBearer and async generator cleanup. It stubs only the
route threadpool scheduling await inline; no asyncio bootstrap/socket/server is
needed. Real scheduling/concurrency remains unverified here. Direct interleaved
async-generator tests additionally hold two live scopes at once, verify each
bearer only reaches its own principal's resolver call, reject cross-scope identity,
close one scope and prove the other remains active, then close both.

Actual persisted resolver, profile authority/repository/enrollment and answer
composition run over synthetic SQL/store/transport ports for successful HTTP and
post-provider revocation cases. Evidence covers checked-in connections before
provider use; missing/wrong scheme/oversize/mismatched digest before persisted
checks; existing-principal identity rather than an arbitrary header UUID; exact
resolver and disabled-policy gate; dependency cleanup after success/bad JSON/
profile failure; fixed 404/no answer after provider-triggered revocation; inert
factory/OpenAPI and unchanged closed request; and generic factory compatibility.
The isolation test patches only the exact resolver entry with a synthetic
context manager and logs principal IDs rather than bearer values.

## Scope and remaining app wiring

Exactly four assigned sibling files changed: the existing router plus new
adapter, focused adapter tests and this proof. Existing generic-router tests,
PR150 resolver, PR151 listing source, app/settings, SDK/generated/schema and
unowned sources were not edited. No actual database, ASGI server, provider, real
credentials, network/target/web request, WSL, install or Git operation occurred.

Main still must independently review/integrate this seam and choose the actual
server-side per-case profile pin, owner engine/root/store/transport and current
principal dependency for an explicitly enabled app mount. The route is not
available in the normal app merely because these factories exist. Listing
integration, generated contracts and actual application proof remain separate.
Fresh authority checks are observations, not atomic leases against later
revocation; synchronous callbacks cannot be interrupted while executing.

## F1 outer-lifetime correction

Independent review held the initial adapter: closing the outer authentication
generator did not close an already entered resolver, which held its own copied
bearer and still-active callbacks. Acquisition could also finish after outer
closure and yield that admission. The initial 18-test evidence above did not prove
these cases; it is historical rather than acceptance of this lifecycle behavior.

The corrected adapter now checks outer lifetime after resolver acquisition,
immediately before yielding, on result release before inner cleanup, and again
after inner cleanup. It yields a detached exact admission/context with wrapped
authority, profile authority, reader and cancellation callbacks. Authority/profile
checks reject inactive scopes before observation and discard positive results if
the outer scope closes while observation runs. Reads check before invocation and
again before releasing bytes. Cancellation becomes true on closure, including
closure during the original callback. A resolver's copied bearer cannot extend
the authenticated request's lifetime. Underlying resolver source is unchanged.

Deterministic regressions close the outer generator while the inner resolver is
entered: every callback then denies/cancels without further SQL, actual
case_answer returns no answer with zero provider calls or secret lookup, and
normal result release raises fixed 401. A second entered/live scope remains
authorized and completes an actual fake-transport answer. Another regression
closes during acquisition and proves the admission is never yielded, all
checkouts return, no dispatch occurs and a second scope still works. Four callback
interleavings close during authority/profile/read/cancellation and prove the
observation or bytes are discarded and result release fails. Tests use explicit
generator close operations, with no timing/thread assumptions or bearer reflection.

One corrected focused run using the same two-module command: **21 tests passed
in 1.140 seconds, exit 0** (11 adapter tests plus all 10 unchanged generic route
tests). No live operations or broader checks occurred. The router source remains
byte-identical to the prior four-file freeze; only adapter, adapter test and this
proof changed for F1. This is still synchronous boundary checking, not forced
interruption of an already-running external callback or an atomic lifetime lease.

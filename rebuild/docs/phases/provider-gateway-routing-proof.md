# E2.2 provider role routing and fallback

Status: implemented with scripted adapter evidence; integrated E2.2 acceptance
remains pending. Scope is exactly the new routing gateway, its contract test and
this proof. Existing answer, profile authority, provider transports, local/Ollama,
shared dependency/schema and application wiring are unchanged.

## Selected responsibility and configuration

The supported gateway implementation is the small application-owned Python
`adapters.models.routing_gateway.RoutingGateway`. It owns role selection and
explicit ordered fallback for one complete-compatible provider request. It does
not install another gateway or create a second retry layer inside an adapter.
The approved E2.2 checklist requires route-by-role, timeout/retry budgets,
per-attempt accounting and privacy constraints; this slice implements that seam
without claiming the whole advanced-profile family is accepted.

Version1 RoutingPolicy is a frozen strict DTO with planner/investigator/reviewer
plans, distinct explicit profile UUIDs, maximum attempts, per-attempt seconds and
explicit source/target/error fallback edges. JSON dump/revalidation restores the
policy in the scripted fixture. Configuration carries no credential values,
endpoint discovery or executable adapters. Actual profiles, authority callbacks,
store and attached transports remain separately application-owned. Their durable
configuration, binding/restore and app/operator presentation are future wiring.

Each injected Destination retains the existing Profile and Transport.complete
contract plus a bounded configured privacy-domain label and local cancellation
callback. Existing validate_profile enforces the exact DeepSeek endpoint; this
slice expands no endpoint and binds no local provider. Role selection overwrites
the outgoing model from the selected authorized Profile. Streaming is explicitly
unsupported; request keys and detached JSON are bounded. No tool execution,
citation verification or answer construction is introduced.

## Authority and privacy before spending

Each route uses the existing ReadOnlyContext.authorize_profile current-authority
port before credential retrieval, again after retrieval, and after provider
return before publication. App integration must supply the existing persisted
purpose-bound authority closure for each exact selected profile; a route label
or catalog entry grants no authority. Tests use an inert authority callback,
not a live database proof. Context cancellation and each destination's attempt
cancellation are checked around blocking boundaries.

Every destination resolves its own credential_ref through the injected existing
SecretStore. An exact SecretValue is retained and cleared in finally, including
failed call, cancellation, revoked authority and control interruption. A fallback
never reuses the first destination's credential. No real credential is supplied
or inspected in this evidence.

Fallback requires all of: the next configured distinct destination; explicit
source/target edge; an explicitly listed provider_unavailable, provider_timeout
or provider_rate_limit error; equal configured privacy-domain labels; equal fixed
endpoint; fresh authorization; remaining calls/tokens/global time. No implicit
retry to the same profile occurs. Missing edge or privacy mismatch yields a
non-dispatched blocked attempt before destination credential or adapter access.
Auth, schema, credential, forbidden, budget or cancellation failures do not buy
fallback. Domain labels are trusted configuration restrictions, not evidence of
physical confinement or data-residency guarantees. Cross-domain/local-to-remote
fallback is refused, even when an edge exists.

Each attempt receives a fresh copy of the original request. Failed adapter edits
or responses are never appended to a fallback transcript. Request/response trees
are bounded to65536 serialized UTF-8 bytes,4096 nodes, depth16, containers128 and
bounded scalar types. Response envelope validation requires one assistant choice
and supported stop/tool_calls finish; downstream answer/tool/schema/evidence
validation remains owned by existing contracts and is not replaced by routing.

## Finite call admission, deadlines and accounting

Global wall_seconds starts before request preparation. Each attempt's absolute
deadline is the earlier of the global deadline and attempt start plus configured
attempt_seconds. Authority/credential delay consumes this same budget. The
transport gets strictly positive remaining time, never a reset full timeout.
Global and per-attempt cancellation/deadlines are checked after failed as well as
successful calls. Late responses cannot publish, but their valid reported usage
is retained. A per-attempt timeout can take an explicitly allowed fallback only
within the remaining global time and accounting caps.

There are at most min(policy.max_attempts, Budget.calls) dispatched calls and at
most16 distinct configured destinations. This is a single synchronous custodian
with explicit reentry refusal. It does not preempt a transport blocked inside
complete, poll cancellation while that call owns control, stop a worker, or prove
physical settlement. Trusted adapters must honor passed timeout/cancellation and
own their operation; any physical cancellation requirement needs the existing
owned transport/executor integration. Hidden retries inside an injected adapter
are outside this seam and must be absent/individually accounted before binding.
No background thread, process or new runtime is created here.

Attempt metadata records stable ordinal, role, profile UUID/revision, dispatched
flag, fixed error and existing Usage. Record possible spending before entering
the adapter. Pre-dispatch blocks have calls0/known0/no token reservation; each
dispatched call has calls1, a conservative wire-byte-plus1024 input reservation
and at most512 requested output tokens, narrowed to remaining budget. This is a
reservation convention reused from the existing answer round, not a tokenizer.
Tool bytes stay0 because the gateway executes no evidence tool.

Every dispatched attempt is charged max(reserved, valid reported) for each token
direction, including failed/unknown/late calls. Reservations are never refunded
to buy retries. Reported overrun becomes budget failure before another call.
Valid nonnegative bounded integer usage is provider-reported, not independently
metered; malformed/missing/bool/negative counts remain unknown. Aggregate usage
is unknown independently per token direction if any dispatched attempt lacks
that count. Known subtotals remain available without presenting them as a full
total. Cost remains unknown without pricing proof. The gateway does not infer
an actual monetary price from tokens.

GatewayResult contains the ordered attempt records, aggregate Usage, closed stop
reason/error and selected profile on success. Response is intentionally explicit
private caller data and excluded from repr; default metadata includes no prompt,
response body, endpoint, credential reference/value or raw exception text.
Consumers must not serialize the response as public accounting. On control
interruption the exception is rethrown after secret cleanup, while last_result
retains the dispatched attempt/unknown usage and interrupted disposition.
last_result is in-memory evidence for the operation, not a persistent ledger or
recovery mechanism. An external operation still owns durable recording.

## Actual focused evidence

Existing Python, sibling import path, scripted transports only:

    python -B -m unittest tests.contracts.providers.test_routing_gateway

Initial14 methods passed in0.022 seconds, exit0. The representative reviewer
request selects the second configured profile without calling the first;
induced unavailability follows the explicitly permitted fallback exactly once,
retains the first attempt's unknown tokens and separate credential, and preserves
the second attempt's known subtotal. Cases also cover policy JSON roundtrip;
missing edge/privacy denial before access; revoked authority before/after store
and after provider; global/local/pre-cancel and failure-plus-cancel; blocking
store/deadline; late per-attempt response followed by allowed fallback; exhausted
global/call/policy/token budgets; reported overrun and malformed response;
unknown counts; forbidden/auth/schema no retry; request-copy isolation and repr
redaction; interrupted dispatched call/credential clearing; unsupported request/
endpoint before transport; credential failure and synchronous reentry refusal.

After tightening role input to an exact closed string before any selector
comparison, only the affected invalid-input method was run:1 test passed in0.002
seconds, exit0, including a non-string selector whose equality must never run.
Inventory remains14; no second combined final14 run is claimed. There were no
test failures. All source changes are within the three assigned new files.

No live external target, network call, actual credential/store read, service,
unowned runtime, local inference, dependency install, Git/GitHub/CI mutation,
shared lock/schema edit or application wiring occurred. This demonstrates
scripted routing/control/accounting, not live-provider or integrated app proof.

Source SHA256:
`5366247cc61a3404d9c875e6f06436d5ee4f11edbe7ed11e332a134b593ad3f7`.
Test SHA256:
`060141019f066f86ba4ea256e5e191f38c3ffd825ad7ad2b90909d6ef2a5c329`.

## Remaining integration dependency

Main must independently review this freeze, then bind the actual current
purpose-bound profile authority and independently owned credential/transport
lifecycle, persist/present per-attempt metadata, and reconcile the gateway's
multi-attempt charges with the existing answer-round budget/journal exactly
once. Wrapping complete while dropping these attempt records would hide spending;
adding both counters as independent charges would double count it. No such
wrapper is supplied. Gateway outputs are not approved tool results or answers.
Real finite cancellation/settlement, integrated privacy/configuration restore,
representative app routing and any local destination require separate selected
binding and verification. E2.1 local/Ollama proof remains owned elsewhere.

## Reviewed terminal-error and pending-ledger corrections

Independent source review identified two defects in the preceding source freeze.
First, the post-call attempt deadline could overwrite a terminal typed provider
error with provider_timeout and thereby admit an otherwise forbidden fallback.
Second, only a local dispatched boolean preceded the call; the actual attempt
row was appended after cleanup/usage extraction, so an interruption in that
window could omit possible spending. The earlier14-test and targeted role-guard
observations above are preserved; they did not exercise those two windows.

Terminal typed provider failures outside the three explicit retryable errors
now retain their original error and no-fallback disposition without a later
attempt-clock check changing them into a retryable timeout. This includes
provider_auth, canceled, forbidden, invalid_schema, credential and budget errors.
Original authority checks, privacy restrictions, retryable-error rules and
global/per-attempt caps are unchanged. Successful and retryable-error returns
still receive post-call checks before publication or fallback.

Before entering the provider port, the gateway now appends and publishes one
pending Attempt with calls1, unknown input/output, exact conservative reserved
and charged amounts. `last_result` exposes this in_progress ledger before adapter
control. Once the original cleanup/usage/validation path completes, the same
ordinal/index is finalized in place; a second row for that dispatch is never
appended. Attempt.status distinguishes pending and final. A control interruption
during cleanup or usage extraction leaves the conservative pending row in the
interrupted final receipt, rethrows the control exception, resets synchronous
running state and dispatches no further destination. Pending is explicitly
unresolved metadata, not success or known usage. Existing operation records are
republished during fallback admission as well as at final return.

Actual one focused affected-module run on existing Python:17 methods passed
in0.030 seconds, exit0, no failures. Three new methods add: six terminal typed
errors returned exactly at attempt_seconds3 with global wall_seconds10 remaining,
each preserving one dispatch/credential read and original error; inspection of
the already-published unknown charged row inside provider control, followed by
one same-ordinal finalized known-usage row; and post-return KeyboardInterrupt
in both SecretValue.clear (after inert clearing) and usage extraction, each
retaining one pending row, calls1, full reservations, no output or next dispatch.
All14 prior routing, authority, privacy, accounting, deadline/cancel, secret and
reentry methods passed in that same focused run. All providers/credentials were
scripted/inert; no actual provider, network, Git or other runtime action occurred.

Corrected source SHA256:
`796dce361abcbc705ecbcb9d6d7f0545cd11a5e2f2620e1b344936ee7033fd71`.
Corrected test SHA256:
`e3c9f5d35b3e7ddf2c8ec858a0c963f9b9439917a557fbcfcc8214c8938a99ff`.
Only the same three files changed. Product imports/dependencies, existing shared
authority/transport/Budget definitions and all previous actual observation facts
are unchanged. Independent exact correction review and Main integration remain
required; no live or integrated E2.2 acceptance is inferred.

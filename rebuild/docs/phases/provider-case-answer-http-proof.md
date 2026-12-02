# Authorized read-only investigator HTTP preparation

Assignment: OF-P03-AUTHORIZED-READONLY-INVESTIGATOR-HTTP-PREP-A, 2 December 2026.

## Prepared opt-in interface

`services/api/providers/case_answer_route.py` adds an unmounted FastAPI router
factory with `POST /api/v1/cases/{case_id}/investigator/answer`. Construction and
OpenAPI inspection do not discover configuration, acquire resources or execute a
provider. No application, SDK, generated schema or workflow was changed.

The closed request contains only `expected_case_revision`, explicit unique
nonzero `association_ids` (at most 32), and optional strict booleans
`include_search`/`include_artifacts`. Both default false. No endpoint, profile,
credential, budget, objective, principal or admitted location can be supplied.
The body is capped at 8192 streamed bytes before parsing, checks content length
and JSON media type, rejects duplicate keys/non-finite JSON/invalid UTF-8, and
uses strict bounded DTO fields. Case UUID and authenticated principal are explicit.

`CaseAnswerBindings` requires injected authentication and a trusted synchronous
resolver context manager. The resolver receives the current copied
`PrincipalContext`, fixed case UUID and validated request. It yields exact
`CaseAnswerAdmission`: persisted `Case`, exact complete committed selected
metadata, existing `ReadOnlyContext`, admitted trusted profile/budget, store,
transport, fresh authority callback and any needed caller-owned composition
resources. The context manager owns cleanup and connection lifetime.

The resolver is responsible for current persisted grants/publication/profile
admission and for only pre-admitting independently authorized immutable locations.
The route does not synthesize this authority from UUIDs, metadata or candidates.
It verifies the returned principal/case, expected persisted revision, persisted
objective and policy pin, exact selected identity set, unique bounded revision/
hash/size metadata, and that any pre-admitted ranges belong to those same selected
associations/hashes and declared byte bounds. It never builds locations from
selection or search output. The existing reviewed `case_answer` is called inside
the resolver's lifetime; its default/list/search semantics remain authoritative.

Fresh resolver authority is checked on admission, composed with every answer
profile-authority check, checked after execution and again after serialization
before disclosure. Concrete case/selection/profile/version freshness must be
implemented by that trusted callback. Search continues through the reviewed core
composition's independent current principal/grant and verified-reader boundary.
The route adds no acquisition defaults or alternate execution implementation.

Response projection exposes only schema version, case/revision, the validated
shipped `Answer`, and bounded usage counters/value-state measurements. It omits
profile configuration, credentials, paths, raw candidate pages and measurement
provenance. Citation IDs/hashes must still match independently pre-admitted
locations. Output is capped at 512 KiB. Errors use the shipped `ErrorEnvelope`
with fixed messages and no raw exception/request/storage/provider details;
unknown and inaccessible resources both map to 404. Authentication failures use
401 and Bearer challenge; revision/cancellation use 409; invalid requests/budget
422, oversize 413, media 415 and unavailable 503. Handler responses are
`Cache-Control: private, no-store`. Failure envelopes contain no partial answer.

## Concrete unresolved production seam

Reported to Main before implementing the preparation: shipped
`services/api/profiles/authority.py` exposes CONFIGURE, ENROLL and
EXECUTE_DIAGNOSTIC only. Execution currently requires a write grant and local
bearer for the diagnostic purpose. There is no investigator-purpose persisted
profile/selection resolver. This slice does not reinterpret diagnostic permission
or expand purposes. A separately reviewed resolver/current-profile authority
binding is required before production mounting. Persisted `Case.revision` is the
available source-version pin; no separate invented source-version API was added.

## Actual focused verification

The first TestClient run stalled before any route case completed. It was stopped.
One bounded 15-second faulthandler diagnostic identified Windows asyncio event
loop bootstrap waiting in `socket._fallback_socketpair -> accept`, reached from
TestClient's AnyIO portal. It exited 1 on its diagnostic timeout. No passing
TestClient, real event-loop or threadpool execution is claimed.

The focused test harness was corrected to drive the ASGI app directly with
in-memory receive/send coroutines and explicit authenticated state. Only the
threadpool scheduling await is stubbed inline; an unexpected actual coroutine
suspension fails. This requires no event-loop bootstrap, loopback socket or
network server. Production still uses Starlette `run_in_threadpool`; actual
scheduling/concurrency remains for later app/CI verification.

Using the existing interpreter with bytecode disabled:

```text
python -B -m unittest tests.contracts.providers.test_case_answer_route -v
```

Corrected focused suite: **10 tests passed in 1.962 seconds, exit 0**. It uses the
real FastAPI route/dependency/error/body/response processing and actual reviewed
case_answer/answer composition. The trusted resolver, authentication, reader,
observation engine, profile authorization, secret store and transport are
synthetic. Configuration lookup and engine creation are patched to fail if used.

Coverage: a successful independently admitted byte read and citation; known and
unknown usage redaction/cleared synthetic secrets; actual search composition with
empty admitted ranges and candidate-only outcome; strict bounded closed input
and duplicate JSON before resolver/store; media/size rejection; unbound/auth and
unknown/inaccessible errors; persisted revision/objective/policy/scope/principal
pins; pre-dispatch and post-read revocation; provider budget/cancellation/raw
failure mapping; response size; inert construction and closed OpenAPI input.

## Scope and limits

Exactly the three assigned new sibling files changed: router, focused test module
and this proof. No route was mounted. No application/aggregate SDK/schema,
existing profile authority, binder, answer loop or unrelated source was edited.
No actual database, WSL, credential, secret acquisition, provider/target/web
request, installation or Git operation occurred. The initial TestClient diagnostic
did attempt its internal Windows socketpair bootstrap, as recorded above; the
passing suite uses no sockets.

This is preparation with injected trust, not proof of normal-app availability or
production persisted authorization. Caller-resolver ownership and freshness are
essential. Revocation checks are observations rather than atomic leases, and
synchronous operations cannot be interrupted while running. Main owns independent
review, the missing concrete resolver/purpose decision, generated contract,
mounting and eventual actual application proof.

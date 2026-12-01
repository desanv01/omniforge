# Read-only run timeline HTTP entry

The existing run router now contains `GET /api/v1/runs/{run_id}/timeline` with
operation ID `get_run_timeline`. It consumes `event_principal`'s trusted current
digest context, one fixed path run UUID, bounded decimal after/Last-Event-ID cursor
and decimal limit (1–100, default25). Missing digest binding refuses503 without
falling back to legacy principal IDs or opening a connection. Authentication uses
the existing dependency; no credential parser or model identity input is added.

The request owns one engine connection scope and calls the shipped storage binder.
It validates a closed, frozen, strict bounded response DTO before leaving that
scope; connection exit finishes before response serialization. A close failure
discards success. The response uses only the payload-free projection fields and
retains partial/cleanup/terminal-label and supplied-metadata authority semantics.
No complete history, run success or durable cleanup claim is introduced.

A route wrapper applies private/no-store cache headers to success, authentication,
validation and fixed errors, including early dependency failure. Unknown/denied
run access shares404not_found; cursor ahead stays409event_cursor_ahead. Other
storage failures use503timeline_unavailable. Existing ErrorEnvelope conventions
and fixed messages prevent raw parser, driver, payload or credential reflection.
The wrapper belongs only to the new timeline subrouter; existing events/SSE,
write, cancellation and scheduler paths remain unchanged.

Focused real in-process FastAPI tests use fake trusted scope/storage/engine context
only: success/redaction/partial labels, decimal bounds, unauthorized/unknown/ahead,
absent binding, connection settlement/error, response-model refusal and original
route presence. Initial invocation reported 7 passes/1 error in 0.801s: a fixture
assumed every app route exposed `.path`, while this FastAPI represents included
routers lazily. The fixture now inspects the original route collection directly.
The same focused suite passed all 8 tests in 0.783s, exit 0, on 1 December 2026.
Command from rebuild root: `python -B -m unittest discover -s tests/contracts/investigation -p test_run_timeline_route.py -v`.
No actual DB, network socket, deployment,
external service, credentials, install, app/schema/client/OpenAPI/generated edits
or Git operation. Main owns later isolated generation and hosted verification.

## Actual application middleware check

Independent review identified that real `create_app` middleware overwrote the
timeline route's restrictive cache header. Main owns the shared application fix:
preserve the exact `private, no-store` header while retaining default `no-store`
for other responses. The route and response-contract source remains unchanged by
this follow-up; only the assigned test and proof were extended by this owner.

The revised focused suite passed all 10 tests in 1.307s, exit 0, with no failures
or skips on 1 December 2026. Two new cases instantiate the actual application after
mocking `Settings.from_env` before module bootstrap and passing `settings=None`.
They use fake auth-query and storage connections, synthetic bearer text, and the
real application auth dependency, middleware and request-ID behavior. Timeline
success, 401 authentication and 404 access failure retain `private, no-store`;
the unrelated system health response retains `no-store`. Acquired fake auth and
timeline connection scopes close, and the fake engine is disposed by app shutdown.
No real config/credentials, DB acquisition, network, service or runtime was used.
The prior isolated-router evidence and fixture failure remain recorded above.

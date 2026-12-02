# Portable report HTTP/core proof preparation

Assignment: finite proof preparation for OF-P04 authorized portable report HTTP. Date: 2 December 2026.

Exactly two new files are prepared: tests/integration/core/run_portable_report_http.py and this proof. Product source, shared configuration, generated schemas/client, routes, workflows and existing fixtures remain unchanged. This preparation is not an executed PostgreSQL or HTTP/core acceptance claim.

## Explicit Main-owned execution seam

PortableRunReportHttpCoreProof has engine=None. Main must explicitly inject its dedicated migrated disposable READ COMMITTED PostgreSQL engine and load this class. There is no engine construction, backend discovery, config path, standalone runner, actual service start or database action on import. The accepted timeline fixture's setUp and preservation checks are reused by method reference, without inheriting or discovering its test methods. Setup creates fresh synthetic principals, read-only case grants, queued journal metadata, terminal/cleanup labels and a payload sentinel, using the accepted fixture operations. Rows remain retained for inspection; no cleanup deletion is added.

At test execution only, the fixture constructs the real services.api.app.create_app and sends in-process TestClient requests to the delivered report route. Settings.from_env is mocked before module bootstrap and settings=None is explicit. A test-only engine lease delegates connect to Main's exact injected engine but makes application shutdown dispose a counted no-op, preserving Main's engine lifecycle ownership. Every client context asserts one application disposal call and zero checked-out connections. No product source seam or configuration discovery is introduced.

Authentication is the real application Bearer dependency and principal/token SQL. The only token preimages are the accepted fixture's freshly generated synthetic public-timeline principal identifiers; no stored/private credential or configuration is read. The report route, storage binder, authority SQL, watermark page SQL, portable composer, DTO admission and canonical response are not mocked. The test-only lease changes engine disposal ownership, not queries or authorization behavior. There is no listening API server or external HTTP target.

## Three prepared tests

1. Authorized partial/resume/empty JSON: the real stored three-event journal yields first sequences 1–2 at limit 2 with next_after 2 and has_more/partial true; after 2 yields sequence 3, no further events and partial true; after 3 yields an empty resumable end window. All responses retain private/no-store and application/json. Evidence/reference arrays remain empty, raw payload/sentinel absent, and claim/terminal/cleanup/completeness caveats remain explicit.
2. Equal fixed denial: inaccessible run, missing random run and foreign caller use the same ahead-shaped cursor but all return indistinguishable 404 envelopes after removing only request_id. This prevents a watermark distinction for unauthorized scope. Missing Bearer authentication separately returns the fixed 401 challenge. All outcomes retain private/no-store and no raw diagnostic/payload disclosure.
3. Genuine authorized watermark distinction: stored next_event_sequence 4 and requested cursor 4 produce actual authorized event_cursor_ahead 409 through the real binder; the same-shaped inaccessible run remains 404. A narrowly scoped SQLAlchemy before_cursor_execute fault on the metadata page alone produces fixed report_unavailable 503 after real auth/current authority, without returning private fault text. The observer is removed in finally and a subsequent authorized empty report succeeds. The 503 is deliberate test-only read-fault injection, not evidence of a naturally occurring driver outage.

Before and after each test, row snapshots, schema projection and migration checkpoint must compare equal; READ COMMITTED and current MIGRATION are asserted. Reused fixture cleanup verifies all preexisting rows/schema remain intact and the pool has zero checked-out connections. Every completed HTTP response also checks zero checked-out connections, establishing that auth/report request connections exited before response delivery. The proof does not infer run cleanup from those connection checks or from terminal/cleanup labels.

## Preparation evidence and limits

Worker preparation only syntax-parses this module with ast.parse. The module is not imported or executed, the engine is not supplied, no TestClient is started and no PostgreSQL query occurs in this work round. No test success count is claimed for these three prepared tests. Main owns actual engine injection, dependency/runtime availability, the execution command, evidence capture, settlement and any workflow registration.

No actual DB, API service, WSL, network target, credentials, configuration, installation, Git or hosted operation occurred. Only the two allowed new paths were written; no user data or other files changed. Exact hashes are reported separately to Main. No operation remains active. This fixture remains subject to independent review and actual platform proof.

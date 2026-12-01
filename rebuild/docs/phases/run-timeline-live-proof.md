# Coordinated run timeline browser fixture

OF-P04-COORDINATED-TIMELINE-BROWSER-A prepares one opt-in real-browser test.
This delivery is source preparation, not an executed browser/API/PostgreSQL proof.
Main owns the disposable backend, synthetic seeding, frontend listener, actual
execution, independent acceptance, hosted delivery and resource settlement.

New spec: tests/e2e/core/timeline_live.spec.ts.
Exact test name:
`coordinated local API serves 26 journal events with exact paging and indistinguishable denied runs`.

## Main-supplied fixture contract

The spec skips unless OMNIFORGE_TIMELINE_FIXTURE_FILE is explicitly set. Discovery
imports have no file reads, browser, HTTP, config discovery or backend operation.
The opt-in test reads only that fixture and its explicitly supplied token path.
Fixture UTF-8 JSON is bounded to4096 bytes with exactly these fields:

```json
{
  "schema_version": 1,
  "token_file_path": "<Main-supplied private synthetic token file>",
  "allowed_run_id": "11111111-1111-4111-8111-111111111111",
  "inaccessible_run_id": "22222222-2222-4222-8222-222222222222",
  "nonexistent_run_id": "33333333-3333-4333-8333-333333333333",
  "expected_final_event_type": "cleanup_received",
  "raw_payload_sentinel": "OF_TIMELINE_SYNTHETIC_RAW_PAYLOAD_V1"
}
```

The example UUIDs are placeholders. Main chooses three distinct lowercase,
non-nil synthetic UUIDs. The token path is not an example of a real path and
must not be committed in a fixture. Token file UTF-8 content is bounded to512
bytes; its trimmed bearer token must be1–256 RFC6750-style token characters.
No token content, private path or raw response is included in test diagnostics.

Coordinate the seeder with this exact26-event journal for the allowed run:

| Sequence | Event type | Expected displayed label |
| --- | --- | --- |
| 1 | queued | Queued |
| 2 | running | Running |
| 3–24 | lease_renewed | Lease renewed |
| 25 | succeeded | Succeeded |
| 26 | cleanup_received | Cleanup received |

Every source payload must contain the fixed synthetic raw sentinel named in the
fixture, so its absence tests actual projection, not an empty source payload.
Main must admit/persist the synthetic events under the real schema and expose
the route's current authenticated principal. Grant that principal the allowed
case read scope. The inaccessible run must really exist under another ungranted
case; the nonexistent ID must really be absent. The token must also permit the
existing Cases connection check. These are controller prerequisites, never
created or inferred by the spec. The fixture format, final event and sentinel
were proposed to Main before freezing; any change requires coordinated source
revision rather than silent test expectation drift.

## Prepared assertions

No route interception or mocked HTTP is used. The browser navigates through the
shipped connected workspace and generated client. It observes the actual route
responses while submitting the known UUID, clicking Next and restarting.

- Page1 requests exactly after0/limit25 and receives sequences1–25/next25/has-more.
- Page2 requests exactly after25/limit25 and receives sequence26/next26/no-more.
- Restart requests exactly after0/limit25 and restores sequences1–25.
- Each response binds the allowed UUID and metadata authority, correct partiality,
  closed event metadata fields, exact labels and terminal/cleanup flags.
- Every row displays its corresponding precise received UTC value in `time`.
  Bearer transport stays in the header; timeline responses are private/no-store.
- Source raw sentinel is absent from serialized timeline responses and visible
  UI. Terminal and cleanup disclaimers remain visible; end is only response end.
- Inaccessible and nonexistent runs both return404/not_found with the same fixed
  `Resource not found` message and the same UI unavailable outcome, no old journal
  or misleading Retry/Restart action. Request IDs are intentionally not compared.
- No page errors or browser-storage entries occur; disconnect empties auth input.

Tracing, screenshots and video are disabled within this spec, including credential
entry. Failure paths blank the page before throwing a fixed error, discard the
original parser/locator/transport exception and keep only bounded assertions.
Success also settles to a blank page. Main should preserve only sanitized result
receipts and never attach token files or raw payloads.

## Inert validation and later execution

The UI owner may run installed Playwright discovery only:

```powershell
Set-Location apps/web
node node_modules/@playwright/test/cli.js test timeline_live.spec.ts --list
```

Main later starts its approved exact-source synthetic runtime and existing
same-origin frontend proxy, then supplies the private fixture environment.
OF_TIMELINE_TEST_URL may select that owned frontend; the spec permits only an
HTTP127.0.0.1 origin with root path, no credentials/query/fragment. Its default
is the existing64110 frontend convention. Main then runs the named spec with
the already installed supported headless browser. The spec does not start or
stop any listener, provision a database, mutate cases/runs, or read legacy state.

Actual browser/core/DB behavior, token authority, source payload seeding and
resource settlement remain unexecuted by this worker. Existing UI and synthetic
tests, API, generated client, locks and configuration are unchanged.

Executed preparation check: installed Playwright `--list` exited0 and found
exactly1 test in1 file at timeline_live.spec.ts:41. The test body did not run;
no fixture/token read or browser/backend action occurred. This confirms inert
discovery only and does not establish the assertions' live runtime outcome.
# Main execution result

On 1 December 2026 the coordinated test ran successfully against application
commit `1dbf9bc9285aec6c6136bc4cf97108c16117eb5b`. Main verified all 370
extracted source files against the exact Git archive and used the existing
locked frontend dependencies and installed headless Edge. The application
ran normally with a dedicated local Docker PostgreSQL using the pinned
cached image. The test passed once in 3.9 seconds, 5.7 seconds total.

The real workspace used its generated client and sent authenticated requests
through Vite to the loopback application. PostgreSQL supplied 26 journal
events. Exact cursors `0`, `25`, and `0` passed. Missing and inaccessible
runs had the same 404 and visible message. The raw payload sentinel and
synthetic token stayed out of displayed results and browser storage. The
test rechecked the approved page origin before entering credentials and
read the real Authorization header through Playwright's full header API.

Main observed zero owned containers and verified that the private database,
API, and frontend published ports closed. The drill used a read-only grant
and synthetic data. It established journal display and authorization for
this selected browser path. Run execution and cleanup outcomes remain
separate proofs.

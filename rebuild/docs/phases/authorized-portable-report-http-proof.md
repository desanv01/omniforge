# Authorized portable report HTTP proof

Assignment: OF-P04-AUTHORIZED-PORTABLE-REPORT-HTTP-A. Date: 2 December 2026.

The shipped run router now exposes read-only GET `/api/v1/runs/{run_id}/report`, operation ID `get_run_portable_report`. It uses the same current PrincipalContext dependency as the timeline endpoint, with no legacy-principal fallback. The route invokes the merged current-authority `bind_run_portable_report_storage` on its request-owned connection and returns the resulting canonical JSON bytes only after that connection's context has exited successfully. It acquires no evidence resolver and accepts no location/body/model-identity or generic composition arguments. Unsupported/duplicate query parameters are refused instead of selecting extra scope.

The route inherits the timeline's strict decimal cursor/window rules: UUID run path, optional after (at most 19 characters), optional Last-Event-ID header (at most 19), default after zero, matching dual cursor values or a fixed conflict, and limit as a decimal string of at most three characters, default 25 and admitted 1 through 100. Accept does not turn this report into an SSE stream. Canonical output remains bounded to the shipped 256 KiB report ceiling and is re-admitted through the closed HTTP DTO before return. The single timeline run/cursor/event count must match the authorized request, and JSON bytes must equal the DTO's canonical serialization. Malformed, expanded, noncanonical or body-bearing responses are discarded.

The HTTP profile contains one run window and no resolved/requested evidence locations. It retains explicit after_sequence, next_after, has_more, partial and aggregate partial_windows for resumption, plus the portable report's terminal/cleanup/completeness/claim limitations. Neither raw run payloads nor evidence bodies are returned. No report-content or generated-claim verification is implied. Current grant/token/connection decisions remain in the approved binder; closing a request connection does not itself establish authority or cleanup of a run.

All report outcomes, including dependency/authentication/validation failures, use `Cache-Control: private, no-store`. A report-specific subclass reuses the timeline route wrapper with a report_unavailable fallback; the original wrapper's timeline defaults and existing event/write routes remain unchanged. Missing authentication is the fixed 401 Bearer challenge; missing/foreign/revoked context is the common 404 not_found; conflicting/ahead cursors are fixed 409 errors; malformed inputs are fixed 422 errors; storage/composition/connection-exit failures return fixed 503 report_unavailable. Dependency text, supplied diagnostics and tokens are not reflected.

## Authorized narrow storage extension

During implementation the existing portable storage branch was found to flatten its private cursor_ahead watermark failure into reader_failed. Main explicitly extended ownership to the minimal correction in timeline_storage.py and its affected storage contract test. Only a conclusive private page_failure equal to cursor_ahead is translated, after leaving the report exception handler, into the existing RunTimelineStorageError cursor_ahead. Before exposing that distinction the same current authority is re-read and connection liveness rechecked; denial/token/grant loss or invalidation wins as a forbidden report error. Other portable errors are preserved and the existing timeline branch and SQL are unchanged. The route maps that fixed storage error to the timeline-compatible 409 without an extra page fetch or duplicated SQL.

## OpenAPI handoff to Main

Main owns generated specification/client outputs; none were edited here. The new GET operation has no request body and four OpenAPI parameters: run_id (required UUID path), after (optional nullable string, maxLength 19), limit (string, default "25", maxLength 3), Last-Event-ID (optional nullable string header, maxLength 19). Runtime decimal/range and cursor-conflict checks supplement those string schemas. Successful application/json refers to RunPortableReportPage. Explicit 401/404/409/503 descriptions are present, with FastAPI's usual 422 declaration.

New closed frozen strict response schemas:

- RunPortableReportWindow: timeline references the existing RunTimelinePage (unchanged); location_ids is an empty bounded string tuple (maxItems 0); reference_relationship is caller_supplied_not_attested.
- RunPortableReportPage: windows has exactly one RunPortableReportWindow; evidence is an empty tuple (maxItems 0; no resolver profile); partial_windows is boolean and must equal its timeline partial flag; unresolved_evidence is exactly false; schema_version is exactly integer 1; authority is supplied_metadata_only; journal_completeness is not_attested_caller_boundaries_only; terminal_state is not_inferred_from_labels; cleanup is not_inferred_from_labels_or_absence; claim_verification is not_performed; association_relationships is not_attested; inaccessible_data is not_acquired.

Neither schema permits additional properties. The route returns already validated canonical bytes as application/json rather than allowing later model serialization to select/disclose more fields.

## Executed in-process evidence

The initial sandboxed TestClient run stalled at the first actual application startup, produced no completed test result, and was interrupted/settled with exit 1. A read-only OS process-inventory diagnostic was unavailable under that sandbox; the test session itself confirmed exit. No result from that interrupted attempt is counted as passed. The supported scoped approval route then permitted Windows local IPC for the synthetic TestClient run; all auth, engine and storage remained injected fakes, with no live API service, database or network target.

The existing backend Python environment, rebuild PYTHONPATH and bytecode suppression ran:

```text
python -B -m unittest tests.contracts.investigation.test_authorized_portable_report_route tests.contracts.investigation.test_run_timeline_route tests.contracts.investigation.test_authorized_portable_report_storage -v
Ran 25 tests in 5.281s
OK
```

Seven new HTTP tests cover canonical metadata success and resumable bounds; request connection exit; absent/current context and Bearer errors; malformed cursor/limit/UUID and unsupported identity/evidence arguments; fixed denied/ahead/failure envelopes; strict closed response/canonical/size validation; OpenAPI operation/field bounds and retained old route IDs; and actual services.api.app.create_app middleware with mocked Settings.from_env before bootstrap. Actual application requests prove 401/200/404 retain private/no-store, request IDs remain consistent and unrelated health retains its existing no-store. The ten existing timeline HTTP tests pass unchanged, and eight storage composition tests pass with the new genuine scoped cursor-ahead/current-authority-loss/generic-reader-error distinctions.

A final narrow liveness guard was then added for invalidation during the translated cursor error's final authority-result close. Only the affected eight-test storage module was repeated: **8 tests in 0.025s, OK**. This verifies that authority-result-close invalidation also returns forbidden, without changing the HTTP source. No assertion failure occurred. No broader suite was repeated after that bounded change.

The complete six-file owned delta consists of routes.py, contracts.py, the new route test, this proof, timeline_storage.py and the one affected storage test. No generated sources, workflows, schemas outside the new DTO declarations, user data or unowned files changed. No actual DB/API service, provider, scheduler, credential/network target, installation, Git or hosted operation occurred. Actual storage/API runtime evidence, independent review, OpenAPI/client generation and integration remain Main-owned. No operation remains active; exact hashes are supplied separately.

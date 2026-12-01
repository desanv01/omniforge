# Run timeline UI — bounded metadata page

OF-P04-RUN-TIMELINE-UI-A is implemented for review. The connected workspace has
a peer Run timeline destination for an explicitly supplied known UUID. It uses
the reviewed generated `getRunTimeline` operation, requesting at most25 entries
with the exact decimal `after` cursor. It does not discover, start or modify runs.

The viewer retains one page only. Next replaces that page, and Restart explicitly
requests cursor0. Every response is checked against the requested run/cursor,
safe integer sequence/next values, contiguous ordering, page size, partiality,
known vocabulary, label flags and UTC timestamp shape before metadata is shown.
The viewer projects an allowlist rather than rendering arbitrary properties.
Raw payload, original timestamp, error content, diagnostics and paths are not
displayed. The precise UTC string is preserved in a semantic `time` element,
including fractional seconds. Attempt UUID is optional metadata.

Partiality and event-label warnings remain visible. End of response, succeeded,
canceled, interrupted and cleanup labels establish neither current run status nor
verified cleanup. A404 has one fixed unavailable message;401/403 direct reconnect;
the documented409 cursor-ahead response directs restart. All other failures use
fixed retry/verification messages, with no server error reflection.

Input edits, replacement requests, destination changes and session teardown abort
and invalidate old work. A monotonically increasing request identity rejects late
completion. Old page and retry state clear before pending work and on edits/auth
changes. One atomic polite status carries loading, progress and failure feedback.
Native form submission validates the visible UUID field and focuses invalid input.
Navigation focuses the destination heading. Activating a disappearing page or
recovery control moves focus to the stable heading before pending work removes
that control. Completion never moves focus again, preserving any deliberate
field or navigation focus chosen while the request was pending.

## Measured proof

Used the existing locked React19.3.1/Vite8.3.5/TypeScript6.0.3/Playwright1.64.1
tooling. No install or shared generation. An isolated candidate was prepared by
Main from the exact reviewed PR92 contract revision3cdac44; only the allowlisted
UI development files were copied into it. Sibling generated durable-import
artifacts were preserved and were not overwritten or used for this proof.

Strict no-emit TypeScript compile and production Vite build passed against that
candidate. Build output:31 modules,13.32kB CSS/259.18kB JS (gzip3.56/80.42kB).

One routed-network Playwright spec passed in installed headless Microsoft Edge.
It covers UUID validation/no network on invalid input, native Enter, active nav
and heading focus, exact cursor0→2/restart, precise UTC preservation, replacement
rather than appended pages, terminal/cleanup non-attestation, empty page, fixed
404/401/409/503, unsafe cursor and wrong-run refusal, retry, pending-page removal,
ID/view/session cancellation and late responses, original Cases navigation,
atomic status,320px overflow check and no payload/error sentinel disclosure.
Desktop1280px and mobile320px screenshots were inspected privately. A focused
rerun after adding the session-cancellation assertions/screenshots also passed:
1 test,3.5seconds test body,6.0seconds total. No real token, backend or data was used.

Initial browser navigation timed out against the sandbox-context Vite listener.
A bounded context diagnostic observed no HTTP response; that exact owned process
was stopped. Restart through the supported approval route in the browser context
resolved it, and the same focused spec passed. No product change or unchanged
retry was used for that environment correction. All server requests in the test
were fulfilled by synthetic route fixtures.

Reproduce with accepted generated contracts and installed tooling, from apps/web:

```powershell
node node_modules/typescript/bin/tsc --noEmit
node node_modules/vite/bin/vite.js build
# Separate owned loopback server; choose a confirmed free port.
node node_modules/vite/bin/vite.js --host 127.0.0.1 --port 64512 --strictPort
# In another terminal, use installed Edge (omit channel for installed Chromium).
$env:OF_BROWSER_CHANNEL='msedge'
$env:OF_TIMELINE_TEST_URL='http://127.0.0.1:64512'
node node_modules/@playwright/test/cli.js test timeline.spec.ts
```

The UI owner stopped the exact owned candidate server after verification and
checked listener absence. No backend, database, live provider, existing shared
listener, credentials or Git operation occurred. Real browser-to-core authority
and runtime integration remain distinct unexecuted checks for Main. Existing
Cases mutation/storage behavior was not changed or re-proven by this metadata
test. UI/UX Pro Max form/focus guidance was applied while preserving the existing
design. No design refresh, new theme or broad design-generation claim is made.

## Scoped pre-PR recovery refinement

V1 receipts, all six files, screenshots and manifest were preserved privately.
The refined viewer offers the existing disconnect/reconnect transition for401/403
and no Retry;409 offers only a first-page restart. Transient or malformed responses
offer Retry, and a generic404 offers no misleading recovery control. Normal
first pages have no Restart control; later pages retain it. The redundant
decorative eyebrow, introductory sentence and repeated partial-page note were
removed. The UUID instruction, one atomic page status and journal semantics remain.

The focused spec additionally asserts these exact action sets, exercises the
reconnect transition and409→cursor0 path, and proves focus remains on a field
when the user deliberately moves there during a pending page request.

The changed strict compile and production build passed (31 modules,13.32kB CSS,
259.21kB JS; gzip3.56/80.45kB). The one changed headless Edge spec passed:
1 test,4.0seconds test body,5.9seconds total. Refined320px and1280px screenshots
were inspected privately. The candidate listener was then stopped with identity
verification and listener absence checked. No shared generated, backend, install,
Git or live-data operation was added.

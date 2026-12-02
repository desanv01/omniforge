# Workspace portable run report

OF-P10-PORTABLE-RUN-REPORT-WORKSPACE-A adds an explicit Export visible window (JSON) button to an authorized, loaded Run Timeline page. It uses the PR139 generated `getRunPortableReport` operation through the existing authenticated `api.ts` wrapper. Main explicitly confirmed that wrapper path replaces the assignment's conditional `client.ts` path.

Loading or paging a timeline does not request a report. Only activating Export requests the same run and after cursor, with limit 25. The response must match the visible page's run, cursors, event metadata, partial flag and has-more flag exactly. A concurrently extended or otherwise changed window is refused until the timeline is reloaded. Empty windows are exportable and retain the contract's absence-of-completeness and state limitations.

The downloaded JSON contains one run window, its original and precise UTC timestamp strings, event labels, attempt metadata and explicit cursor boundaries. It preserves the contract's fixed supplied-metadata authority, unattested completeness/association relationships, unperformed claim verification and non-inferred terminal/cleanup declarations. Evidence and location-reference arrays must be empty. Unknown properties, expanded evidence, unsafe cursors, invalid metadata and changed scope are refused. No raw event payload, evidence body, response diagnostic or token is included. The readable JSON is reconstructed from admitted DTO metadata; it is not claimed to reproduce canonical server bytes or a canonical report identity.

## Lifetime, failures and focus

Pending exports are aborted and made obsolete on a run edit, replacement timeline read, pagination/restart, session/API change, unmount or shared 401/403 notification. Late results cannot create a download for an old window. Generated requests retain the shared auth-loss notification and in-memory token boundary. No token or report state is placed in browser storage. Each temporary object URL is revoked immediately after the download click.

One existing polite atomic timeline status reports preparation, success or fixed failure text. Success distinguishes an available next page and resume cursor from a boundary with no further entries returned. Neither implies complete history or a current run state. A transient report failure permits an explicit new export. Unknown/inaccessible 404 has one fixed unavailable outcome. A 409 offers restart; a malformed or changed response offers a fresh timeline read. A 401/403 retires the page and requires reconnect. Raw response diagnostics are never rendered.

Export does not move focus on completion. If a failure removes the currently focused export control, focus is re-homed to the timeline heading; focus already moved to a surviving control is preserved. Existing timeline navigation and focus behavior remains in use. The existing responsive action layout handles 320-pixel screens without a new style or workspace change.

## Executed evidence — 2 December 2026

The private candidate used delivered Main frontend source (provided baseline reference `f6c12292`) and the exact PR139 generated contract candidate (provided head `6d625f73`). Thirty-one unowned source/dependency/configuration/regression files were verified byte-for-byte against those supplied sources and frozen separately. Main checkout, sibling generated files and installed dependencies were not edited.

- Strict TypeScript (`tsc --noEmit`): passed.
- Final production build: passed, 35 modules; CSS 16.18 kB / JavaScript 281.86 kB (gzip 4.10 / 86.73 kB).
- Initial focused Edge suite: two new export tests plus the unchanged existing timeline test, **3 passed in 11.0 seconds**.
- After refining next-page wording and adding the surviving-focus rejection assertion, the two changed export tests passed again: **2 passed in 10.7 seconds**. Earlier results are preserved.
- Actual synthetic browser downloads were read and compared to the complete expected report DTO for first, resumed and empty windows. Request scope, metadata-only content, filename, no automatic report request, no token/payload/body leakage, empty browser storage and 320-pixel bounds were asserted.
- Failure coverage includes transient 503, expanded fields, expanded evidence, wrong run, unsafe cursor, mismatched window flags, generic 404, 409 and reconnect for 401/403. No refused response downloads a file.
- Held responses completed after next-page navigation, run edit, Cases navigation and disconnect without causing stale downloads. A malformed response arriving after focus moved to the run field preserved that focus.
- Existing timeline pagination, UTC labels, fixed failures, focus, cancellation and authorized Cases-navigation regression passed unchanged.

All API responses were fulfilled by synthetic browser routes. No actual API, database, live credential, provider, package installation, dependency change, public network or Git operation occurred. The owned private loopback Vite process was stopped, its session exited and listener absence was verified. Synthetic download files were confined to the browser test's temporary download lifecycle. No owned service remains running.

## Limits and handoff

This is frontend integration evidence using installed Edge and synthetic responses. It does not establish live authority, journal completeness, source provenance, report-content verification or assistive-technology certification. User-initiated JSON downloads intentionally retain the authorized run-window metadata outside the browser session. Main owns independent review, exact-head CI, delivery and real runtime proof. The five assigned source/proof hashes are frozen in the private handoff manifest.

# Optional investigator answer workspace

OF-P03-OPTIONAL-INVESTIGATOR-WORKSPACE-A adds an optional read-only answer section to the existing evidence workspace. Delivered baseline reference: `04f5fce`. The assigned workspace/API content matched delivered Main before edits (line endings differed); CSS matched byte-for-byte. No meaningful source drift was found.

The generated optional investigator client/schema was used unchanged. Its schema SHA-256 is `c8da82c01a23545371106e27f7b154383c6f72cbf3d305b972b1a2ad5684f4b9`. Both generated clients share the existing session's in-memory token, fixed same-origin endpoint, no-store policy and common result/auth-loss handling. No credential is persisted or acquired by this UI.

## Availability and explicit request

The section is absent by default. It requires a currently authenticated open case, a safe positive current revision, a nonempty unique committed selection, and exact `capabilities.features.investigator_answer.status === 'available'`. Absent, unverified, unsupported or differently cased values do not expose a control. The capability's reason is not rendered. Available advertises request support only; current case, profile, selection and access authority remain backend decisions on each request.

Authenticated capability discovery does not invoke an answer or provider. Only the labeled Request investigator answer button sends the generated typed request: case identity, expected case revision, selected association IDs, and explicit false values for optional artifact listing/search. The endpoint uses the saved case objective; this UI does not invent an unsupported question field. The UI explains that an explicit request may invoke the configured provider.

Duplicate submission is blocked synchronously and the native request button is disabled with stable `aria-busy` while pending. One scoped polite atomic status reports progress and fixed outcomes. Cancel aborts and discards disclosure; it explicitly does not claim to undo server/provider work. The same secondary control becomes Clear answer after completion, retaining focus. Explicit clearing returns focus to the request button. Completion does not reclaim focus from another control.

## Safe response presentation and lifetime

Returned case ID and exact revision must match the request. A bounded projection validates outcome, reason, observation text/coverage/citations, claim text/uncertainty/reference lists and the unverified verification category. Citation UUIDs and SHA-256 strings are validated and shown as plain reference metadata. They do not become range-read links or new evidence authority. Unknown response properties and usage/provenance are not retained or rendered.

Observations show partial/unknown coverage. Claims are always labeled unverified with uncertainty and distinct supporting/contradicting reference lists. Insufficient data has its own outcome. Strings render through ordinary React text; HTML, Markdown, links and scripts are not interpreted. This does not verify an investigative claim, original acquisition or provenance.

Every answer is bound to the current API/session, case/revision, selected IDs and their revision/digest/size/publication snapshot, and refresh generation. Edits to that scope hide old output immediately, abort pending work and obsolete late results. Case navigation, replacement refresh, access retirement and disconnect unmount or invalidate the section. Saved layout, Inspector and selected-evidence search behavior remain in place.

Transient and malformed results show fixed text and no automatic retry. Wrong-case/revision or verified-category output is refused. A 404 retires stale case content through the existing unavailable path; a 409 clears stale selection/Inspector state and requires refresh. Shared 401/403 notification retires workspace access and exposes the existing reconnect flow. Raw provider/request/storage diagnostics are never rendered.

## Executed focused evidence — 2 December 2026

The isolated frontend candidate used delivered core and optional SDK files, preserving sibling generated sources and all dependency locks. Forty-nine unowned frontend/generated/configuration/regression files were verified byte-for-byte against delivered Main. Installed dependencies were reused without installation.

- Strict TypeScript (`tsc --noEmit`): passed.
- Final production Vite build: passed, 48 modules; CSS 16.69 kB / JavaScript 298.24 kB (gzip 4.19 / 88.88 kB).
- Initial installed Edge invocation: four tests passed and one new focus assertion failed. The unchanged command palette and both selected-evidence/auth-cache regressions passed. Disabling the focused Cancel button on completion caused the failure.
- One bounded correction retained the control as enabled Clear answer after completion. The two changed answer tests then passed: **2 passed in 7.2 seconds**. Initial source and weak evidence were preserved; the earlier failed five-test invocation is not claimed as a passing suite.
- New tests cover absent/unverified/unsupported/malformed capability values; available with no selection; explicit POST body and authentication; no automatic call; duplicate suppression; pending/cancel/insufficient states; retained completion focus; plain HTML-looking text with no executable DOM; unverified claims, coverage, citation metadata and uncertainty; no browser credential/result storage; and 320-pixel document/control bounds.
- Refusal/cancellation coverage includes wrong case/revision, unsupported verified claims, transient 503, stale selection 409, inaccessible 404, authentication 401, changed selection, explicit cancel, case navigation and disconnect. Late responses cannot restore output. Existing auth/cache regression evidence remains applicable and passed unchanged in the initial invocation.

The backend capability source was pending freeze. Browser routes mocked the exact agreed feature key/status shape; this is compatibility preparation, not executed real capability or provider integration. Every API response was synthetic. No real provider, database, credential, production service, WSL, public network, installation or Git operation occurred. The owned private loopback frontend was stopped, its process settled and listener absence verified.

## Handoff limits

Main owns capability-source freeze, independent review, exact-head CI, integration and actual runtime/provider gates. These results do not establish a real provider call, profile readiness, authorization, provenance, claim verification or assistive-technology certification. The six assigned source/proof files and exact dependency hashes are frozen in the private handoff manifest; prior task evidence remains preserved.

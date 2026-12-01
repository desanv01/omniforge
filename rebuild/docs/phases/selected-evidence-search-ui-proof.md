# Selected evidence workspace search

OF-P10-SELECTED-EVIDENCE-WORKSPACE-A is implemented for review in six assigned
frontend/test/proof paths. Case Detail now contains Search selected artifacts
using the shipped generated `searchSelectedCaseEvidence` operation. No generated
contract, endpoint, application/schema, dependency or configuration was modified.

## Selection and query boundary

Each loaded artifact has a native checkbox beside its independent inspect button;
interactive controls are not nested. Only same-case committed associations with
safe positive revision, valid digest and1–131072 bytes are eligible. Empty,
pending, oversized or malformed rows explain their refusal. Selection is capped
at32 and1048576 aggregate bytes, with selected count/bytes visible. MIME type does
not establish UTF-8 support; the existing backend makes that admission.

The exact literal is retained without trimming or normalization. Nonblank text
must contain no forbidden controls/lone surrogates and at most256 UTF-8 bytes,
measured with TextEncoder. Invalid input focuses its labeled field. Query,
selection and results remain in component memory, with no URL or storage state.

One bounded page of25 metadata matches is displayed. Subsequent requests preserve
the exact opaque cursor, literal and sorted explicit association list. The client
checks case, supplied-only coverage, stable snapshot/query fingerprints and total,
safe bounded intervals, selected revision/digest and unique location identifiers
before showing allowlisted metadata. It checks count/end consistency and refuses
repeated cursors, changed snapshot/fingerprint or unselected/mismatched rows.
It neither interprets the cursor nor computes a new authority claim from it.

No snippets or byte fetch accompanies search. Prefill checks the current loaded
association against the selected snapshot, revision, digest and safe interval,
remounts the existing inspector with those offsets, and focuses Start. Original
bytes load only after the user invokes the existing Read range operation.

## Invalidation and refresh

Query/selection edits and case/session teardown invalidate work and clear old
matches/inspection. Replacement and failed artifact refresh clear selection and
results. More artifacts clears the search page and inspection, then re-reads each
checked association through the generated metadata lookup, bounded to32 explicit
IDs. Checked rows survive only if fresh metadata agrees with the previous snapshot
and any overlapping returned page rows. Changed/foreign/refused metadata clears
selection and requires refresh. This is explicit revalidation, not implicit file
discovery. A failed refresh also discards cached artifact rows and uses fixed UI
feedback without raw server diagnostics.

Request identities, context comparisons and aborts prevent late replies from
repopulating a changed query or selection. Auth failure in search or an explicit
inspector read clears the selected evidence context; upload auth loss follows the
same invalidation callback.401/403 use existing reconnect,409 requires artifact
refresh, and fixed unavailable/validation/temporary messages never echo raw search
errors. A rejected range404/409 also invalidates its prior metadata context.

The new section has one atomic polite status, native form/checkbox controls and
semantic result lists. It preserves the existing visual system and ordinary
Cases/timeline navigation. Result/action rows wrap at320px. Counts describe only
selected evidence, never completeness of a case or unselected sources.

## Actual bounded verification

Main supplied an isolated candidate at exact merged2e5e226 with the verified search
SDK and an existing frontend node_modules junction. Only the six allowlisted
development paths were copied there; sibling unmerged generated artifacts were
preserved. Existing locked TypeScript/Vite/Playwright tooling was reused without
an install. Strict no-emit compile and Vite build passed:32 modules,14.65kB CSS,
269.97kB JS (gzip3.79/83.53kB).

The focused fake-network Playwright spec passed in installed headless Edge. The
initial selected-search scenario passed1 test/8.3seconds body/10.3seconds total.
After extending the inspector auth-loss handling and its affected assertion,
the changed compile/build and same focused spec passed:1 test/7.4seconds body,
9.5seconds total. No unrelated full-suite rerun is claimed.

Coverage includes:

- Native independent selection, committed/empty/oversize eligibility and binary
  MIME eligibility without a UTF-8 assertion.
- No search without selection,258-byte query refusal,256-byte boundary admission,
  exact whitespace/multibyte transport and fixed25-page request.
- Exact returned opaque cursor,26-match two-page replacement, selected snapshot
  consistency, foreign-result and changed-snapshot refusal, payload omission.
- Prefill makes zero range requests; explicit Read range fetches exact selected
  offsets. Query edit removes prior inspection and matches.
- Pending edit/view aborts and late responses, retained current selections after
  More, changed metadata/refreshed selection refusal, failed-refresh clearing.
-32-item and1MiB aggregate boundaries, Cases/timeline navigation, stale409 and
  auth401 clearing/reconnect, plus auth loss during explicit inspector read.
- Atomic status, labeled field/prefill focus, no browser page errors or raw error
  sentinels, and320px document overflow check.320px/1280px screenshots inspected
  privately, containing synthetic fixtures only.

The isolated Vite listener used a confirmed-free loopback64516 port, with every
API response routed synthetically by the test. The exact owned server was stopped
after verification and port absence checked. No live API/DB, real token, provider,
external network, Git or shared listener was used. Main owns actual persisted
authority proof, independent acceptance and public delivery.

To reproduce with the accepted generated contract and installed frontend tools:

```powershell
Set-Location apps/web
node node_modules/typescript/bin/tsc --noEmit
node node_modules/vite/bin/vite.js build
# Separate owned terminal, after confirming the port is free:
node node_modules/vite/bin/vite.js --host 127.0.0.1 --port 64516 --strictPort
# Test terminal:
$env:OF_BROWSER_CHANNEL='msedge'
$env:OF_SEARCH_TEST_URL='http://127.0.0.1:64516'
node node_modules/@playwright/test/cli.js test selected_evidence_search.spec.ts
```

Limits: actual backend authority/storage/UTF-8 behavior was not re-proven here.
Original Cases mutation/storage and timeline semantics remain separately measured
work; this test covers navigation and the changed search/inspection seams only.
The current UI reports match metadata and does not provide snippets, regex,
unbounded selection, automatic byte reads or whole-case search.

## V2 stale-inspection and case-availability correction

V1's exact six files, manifest, both logs and screenshots were preserved before
the narrow correction. Every search dispatch now clears previous inspection and
bytes before replacement, Next or Retry starts, even if the literal is unchanged.
A search404 retires the entire stale Case Detail view behind one fixed unavailable
state. It does not distinguish unknown from inaccessible evidence or leave case
title/objective/revision, import, cached artifacts or Inspector beside a denial.
Only a fresh successful case-plus-artifact reload restores the page.

Replacement refresh hides old case metadata/actions while authorization is pending.
Any failed refresh retires it, rather than displaying a false empty-case state.
Initial and subsequent401/403 reach an explicit access-renewal state with the
existing reconnect transition. Retirement aborts and invalidates in-flight case
refreshes as well as unmounting search/inspection. True authorized empty cases
still show No artifacts yet and retain import. Refresh controls are disabled
while an upload is in flight, preserving its mounted interruption/retry state.
Minimum eligibility copy now states exactly1 byte through128KiB.

The changed strict compile/build passed (32 modules,14.65kB CSS/270.57kB JS;
gzip3.79/83.69kB). The focused Edge spec passed1 test,8.9seconds body/10.8seconds
total. New assertions exercise prefill/read followed by unchanged-literal pending
search then404, no old bytes/metadata/actions, initial401 reconnect, delayed
replacement refresh with old title hidden, failed refresh distinct from empty,
refresh401, and authorized empty/import with protected active-upload controls.
The existing paging, caps, redaction and late-response checks remain in that spec.
Private auth/unavailable-state screenshots were directly inspected. The owned
candidate was stopped and64516 listener absence verified. Actual core authority,
shared resources and Git remained untouched; independent review is still required.

## V3 parent-cache retirement correction

V1 andV2 sources, manifests, logs and screenshots were preserved separately.
Every Case Detail retirement now notifies Workspace. Workspace conservatively
clears all cached case rows and page cursors, cancels its outstanding list request
and advances a request generation. An earlier parent list completion cannot
restore a title, objective, revision or case action after the child retires.

Auth loss uses a memory-only shared-client subscription, removed on session
teardown.401/403 from existing client operations clear parent case caches as
well as Case Detail's own guards. Cases navigation then shows access renewal
and requires reconnect. An unrelated timeline view is not forcibly replaced.
An unavailable case leaves the parent list unavailable; returning via All cases,
sidebar or brand cannot re-expose cached rows. Fresh successful case-plus-artifact
reload, explicit case-access list refresh, or reauthenticated list authority is
required before case metadata is displayed again. Auth-invalid sessions cannot
use a stale pending child observation to bypass reconnect. Ordinary successful
case navigation updates the cached row from the freshly authorized case.

The focused spec now has a second substantive regression beginning with visible
protected list title/objective/revision. It holds an old parent refresh, retires
the detail through search404 and401, delivers the obsolete list response and
exercises All cases, sidebar, brand and the unrelated timeline destination.
Protected fields and controls remain absent without a new list request; explicit
fresh list success or reconnect restores them. Timeline-origin auth loss also
clears the cache without forcing the current scoped view away.

Final strict compile and Vite build passed:32 modules,14.65kB CSS/272.22kB JS
(gzip3.79/84.01kB). The revised focused Edge suite passed2 tests in13.7seconds:
the existing search/inspection suite9.4seconds and parent-cache regression
2.3seconds. No live backend or token was used. The exact owned candidate was
stopped and64516 listener absence verified. The six sibling/candidate paths are
frozen for independent delta review; shared source and Git remain untouched.

## V4 shipped timeline-test compatibility

Hosted suite execution found the older timeline journey continued after401/403
without reconnecting, then expected the ordinary Cases heading. The V3 production
guard correctly withheld Cases. The timeline spec's sibling and candidate copies
were verified identical to the shipped baseline before this test-only correction.
That baseline and the V3 proof were preserved privately.

The existing failure loop still checks every original fixed error/recovery action.
After each401/403 it now explicitly navigates to Cases, verifies access renewal
and absence of ordinary Cases/new-case controls, uses the existing reconnect,
verifies empty token entry and a fresh successful authenticated Cases read, then
returns to the timeline. The subsequent original authorized Cases heading-focus,
pending-request cancellation, session cancellation and redaction assertions remain.
No production guard or selected-evidence test was weakened or changed.

One changed combined headless Edge run passed3 tests in22.7seconds: selected search
12.4seconds, parent retirement3.1seconds, timeline3.6seconds. This was a focused
timeline plus selected-evidence run, not a repeat of the complete hosted suite.
Production source and selected-evidence test hashes remained exactly V3; no new
production build, install, live backend or token operation was needed. The owned
candidate was stopped and64516 listener absence verified. Main owns intended-head
CI and Git delivery of this two-file compatibility correction.

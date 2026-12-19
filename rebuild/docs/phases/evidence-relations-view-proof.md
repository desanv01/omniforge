# Optional evidence relations and selected assets view

10 December 2026; bounded P10.09 preparation. Four new paths only: `apps/web/src/evidence-relations-model.ts`, `apps/web/src/evidence-relations-view.tsx`, `tests/e2e/core/evidence_relations_view.spec.ts` and this proof. Shipping workspace/editor, styles, API/generated contracts, backend, dependencies and locks remain untouched.

The view follows delivered `packages/contracts/investigation/evidence_relations.py` (SHA-256 `3bca93b7fadce59e1d1e2e0f8edcbb14001f22cf16a4b1c825b1e99171cd69cc`) and `infra/investigation/evidence_graph_traversal.py` (`8dc081294d4fdc600a8c5e19694f231f7a26760c233eb1d27fdb143ea155a15e`). There is no mounted relation/traversal read API in the inspected application. No route or grant was invented.

## Default-hidden trusted-selector seam

`EvidenceRelationsView` renders nothing without an explicit selector. Supplying one still does not request metadata automatically; Load selected relations is explicit. A trusted application adapter must provide current session/case identity, exact selection and visibility identities, access revision and independently expected SHA-256 of the producer's exact traversal JSON. It also supplies the selection function and a current-context change subscription. The view uses React's external-store subscription and layout cleanup to clear retired rows and obsolete pending work; the adapter must emit authority/selection retirement promptly.

The selector receives detached context and an abort signal. It is responsible for the real authenticated principal, current grant/visibility observation, coherent report identity and cancellation/transport lifetime. Copying a request or untrusted report digest into current context does not establish this authority. The report itself contains no case/principal/session grant attestation; case binding is independently held caller context, with any displayed case node additionally checked against that context. There is no fetch/URL/token/storage default in this slice.

Metadata is bounded to the shipped traversal's 64 KiB report ceiling, 64 visits/steps, radius at most four, and eight citations per step. The closed JSON shape retains exact selection/visibility/access pins, direction/modes/limits/status, visits, declaration/receipt/method identities and citation coordinates/digests. It checks safe integer coordinates/revisions, endpoint references, direction, unique nodes/declarations, fixed statuses and truncation reasons. Larger server integer values are refused rather than rounded. Unknown fields, body-bearing citations, unsafe counts or promoted verification states refuse. Hash admission precedes JSON projection; the result is detached and recursively frozen. A hash matches supplied bytes only and is not cryptographic grant authentication.

Generation and independent current context are checked after selection returns and after the actual digest await. Explicit invalidation aborts and prevents late disclosure. No awaited cleanup follows the final ready decision. A selector failure gives a fixed unavailable/invalid display with no raw diagnostic or prior rows. Selector implementation and its output remain trusted application dependencies, not acquired authority from an edge.

## Accessible rows and honest relation status

The component uses existing native controls and source-pane design patterns, following targeted UI/UX Pro Max accessibility/async feedback guidance. It has a visible heading, explicit busy load control and one polite atomic status, with empty/partial/error/stale feedback. Focus moves to the stable heading before disabling the activated load control and is not reclaimed at completion. Native endpoint buttons remain keyboard navigable and name their exact kind/UUID. Selecting one shows local endpoint identity details only; it performs no artifact read, cross-case navigation, enrichment, command or target authorization.

The asset portion is deliberately selected artifact/association/location/case identity rows, not an asset inventory reconciler. No name, owner, environment or inferred identity is fabricated. Relation rows preserve declared/extracted/inferred modes, predicates, declaration revisions, source receipt and method hashes, supplied citation references and directional traversal hop. Citation byte ranges retain half-open notation and line ranges inclusive notation. They are metadata references, not links that mint read access.

The shipped traversal admits only `metadata_linked_unverified` edges and declares truth unknown and content verification not performed. It has **no verified-relation state**. The view preserves this distinction explicitly rather than labeling an evidence reference as verified content or verified causality. Inferred relationships remain labeled inferred and unverified. A complete traversal means the supplied eligible visible traversal completed within its selected bounds, not complete real-world relationships or assets. Empty and truncated reports retain those coverage limits.

## Executed focused evidence

One installed offline Playwright helper/static-render invocation:

```text
playwright test evidence_relations_view.spec.ts
7 passed (2.4s)
```

Seven tests cover default-hidden/no-automatic-selection behavior; exact pinned metadata and frozen results; navigable native row markup with no links/grants; empty and partial coverage text; refusal of expanded content, unknown/promoted truth, unsafe coordinates/counts, duplicate nodes and endpoint inconsistency; independent report/selection/visibility/access mismatches; valid held responses after explicit invalidation, removal and authority changes; freshness after deferred actual digest completion; oversized/malformed content and fixed callback-error outcomes. Fixtures are invented strings matching the shipped report shape, not executions of the Python graph observer or live grant checks.

A focused strict TypeScript check of the two new source files passed with installed TypeScript, ES2022/DOM, bundler resolution and React JSX. No failed attempt or rerun occurred. React static output verifies semantics/labels, not actual Tab/focus/subscription timing, viewport, screen-reader or mounted browser operation. Those remain concrete acceptance steps for the application integration; no whole-app build or actual browser pass is claimed.

No browser/service, generic capture, network, shell/extension/target operation, provider, credential, DB, package installation, workflow, Git or CI mutation occurred. The offline test process exited and no owned runtime remains. Existing source and prior proof are preserved.

## Remaining integration gates

Main owns independent review, grouped required CI and product delivery. A real authenticated graph selector/current-visibility observer and its subscription/retirement semantics, a reviewed read API/transport, coherent independent producer/report identity, real browser navigation/keyboard/mobile acceptance and application placement remain missing. P10.09 asset enrichment, broader relation graph layout and legacy navigation retirement are not completed. This source is default-hidden preparation; successful synthetic metadata admission does not grant discovered endpoints or verify relation truth.

## Dispatch/commit and retirement correction

Independent review held the initial seven-test version: the component could dispatch against a newer selector context while labeling its result with the previous rendered context. Also, a batched A→B→A retirement could leave the same final context string and avoid effect-driven cancellation. Original static/model tests did not establish the component lifecycle boundary for those cases.

The actual view now uses `createRelationsViewLifecycle` as its external-store subscription/snapshot/dispatch/commit bridge. Each selector notification synchronously increments an independent version, aborts pending work, clears visible data and publishes a new immutable stale snapshot, even when the selected context returns to the same value before React renders. Last unsubscribe and layout-effect removal cleanup invalidate outstanding work. Inactive views remain hidden and do not select reports.

An explicit load receives the exact rendered snapshot ticket and refuses if it is no longer the store's snapshot or the independently current context changed. The model additionally receives that pinned expected context at dispatch and returns its actual admitted context with ready metadata. The bridge rechecks version, current context and admitted context before commit, then stores the admitted context rather than a captured render label. No asynchronous cleanup follows this commit decision.

Two added tests drive the exact bridge methods wired into the component, rather than only independent model/static markup: a stale rendered A ticket cannot select B or mislabel its result, and B's own accepted ticket commits under B; a held valid A response is canceled across consecutive A→B→A notifications with no intervening render/effect, already-visible A data is retired across the same batch, and unsubscribe aborts a final held request. Snapshot versions, abort signals, selector call counts, no-output outcomes and committed context are asserted.

One corrected focused helper/lifecycle suite: **9 passed in 1.8 seconds**. Focused strict TypeScript of both source files passed. No app, runtime service, browser, network, API, permission default, dependency, broader UI, Git or CI change occurred. Actual browser focus/viewport and real authenticated selector acceptance remain open. Earlier exact identities were model `1a8541ff1e85633a3bdb79079091b63e67252cc026f933f05ea3a5a99389cf17`, view `e50573163a164a83969bc55c91a673d5b296c31604201dcc545f7659f1bcd068`, test `6a8d7225576707e3162d1a9fad0d9ea087e0d054dbe3b44b02dec64227a1c27f` and proof `d376ad73e69e5f2e1267bd03eb201371e110379b6eb9dfd8b7bf022190d7be51`. Those identities retain their original weak-proof limits; corrected hashes are sent separately for Main's delta review.

## Synchronous busy-notification correction

The next review isolated a dispatch gap: publishing busy invokes subscribers synchronously, and a subscriber can retire or remove the view before selection starts. The bridge now rechecks connected subscription, dispatch version, exact pinned context identity and busy snapshot immediately after that publish, before calling the client/selector. It also rechecks independently current context at that boundary. Retirement or cleanup during notification returns canceled/stale without initiating selection.

The new actual-bridge regression attaches a listener that synchronously performs A→B→A retirement or unsubscribe while handling the busy snapshot. Both cases assert zero selector calls, no busy/ready output, and stale cleared store state; cleanup also confirms selector unsubscription. One focused helper/lifecycle invocation: **10 passed in 1.7 seconds**. No browser, runtime, API, network or broader UI work ran. The view component is unchanged. Prior nine-test identities were model `07934577a25756c28a63a918f0967954d94807db6fa6e68a54924b139987b332`, test `a61c70bdfb5c2f8cf27b617b072c1cd7e3ed27bb9d004b452f5cb4a80b3853bf`, proof `b8df5760e13ea77c27de90ed183a3ca51f04c762bc3cd4559d77dac9e4d125d9`. Their evidence did not cover this synchronous busy callback. Corrected hashes are reported separately; all real-authority and browser acceptance gaps remain.

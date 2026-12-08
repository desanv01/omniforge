# Optional source preview client seam

8 December 2026. This preparation changes exactly three new paths: `apps/web/src/source-preview-client.ts`, `tests/e2e/core/source_preview_client.spec.ts` and this proof. Existing shipping editor, workspace, CSS, API wrapper, OpenAPI/generated clients, manifests and locks are untouched. No source-preview route is assumed, invented or mounted.

The DTO follows the delivered reviewed `services/api/source/preview_boundary.py` (SHA-256 `a3314a0a594fe0ac2c6471b6cc8cc828893d13105e1eafb6e397d425f41e67d2`). The server boundary itself remains opt-in and unmounted.

## Exact metadata and independent expectations

The closed result has precisely `schema_version:1`, `kind:source_remediation_preview`, `before`, `after`, `member`, `application:not_performed`, `execution:not_performed` and `remediation_effectiveness:unverified`. Both snapshot identities contain exactly snapshot UUID, snapshot SHA-256, tree SHA-256, file count (1–64), and total member bytes (0–8 MiB). Member change contains exactly before/after SHA-256 and before/after byte lengths (0–65,536). Unknown properties and accessors are refused; admitted output is reconstructed and recursively frozen. The helper additionally checks unchanged file count and the single-member total-byte delta. No source text, member path, diagnostics or evidence bodies are returned.

Each call requires a separately supplied expectation: current session identity, authority version, case ID/revision, association ID/revision and the complete expected before/after/member metadata. An injected current-scope callback must still match before dispatch and after asynchronous response/body work. Expected result pins are captured and detached before awaiting transport, then compared exactly against normalized response metadata. They must come from an independently reviewed source/candidate identity computation; copying the server response into the expectation would defeat this check. Session identity is an opaque local scope generation, not a credential. Neither helper state nor results are persisted.

The closed server DTO has no case/revision/session selectors in its response. Consequently the helper cannot derive or attest those identities from server metadata. A trusted injected port must bind the selected authenticated case/association operation; a reviewed caller must supply and maintain the independent authority scope. Safe product mounting still depends on that integration and on the existing server resolver/preview validators.

## Optional port and lifetime

`createSourcePreviewClient()` is disabled by default and performs no request. An explicit port supplies `currentScope` and `send`. There is no fetch default, endpoint URL, token, authentication acquisition, cookie policy or browser mount in this module. An explicit call passes only case/association selectors, POST method, the bounded raw proposal string, abort signal, redirect-error policy, UTF-8 JSON media type, and both fetch cache and request-header no-store directives. The injected transport must honor those options; a fake or arbitrary callback is not enforced network policy.

The raw proposal is bounded to the server's 96 KiB UTF-8 ceiling. This seam does not claim to validate that proposal as a source edit: the shipped server's proposal and source preview gates remain responsible. Response parsing accepts JSON media type, strict UTF-8, and at most 8 KiB of streamed metadata. The decoder verifies the closed metadata DTO, rather than asserting canonical JSON bytes, duplicate-key lexical admission or server identity. A production transport must reach the trusted reviewed boundary; this helper is not a hostile-proxy/canonical-byte verifier.

Each call invalidates and aborts previous work. Explicit `invalidate()` is also required on caller removal/authority retirement; the shipping editor's synchronous lifetime pattern should be used at eventual wiring. Generation and current-scope checks discard valid held responses from earlier calls or authorities. Aborting pending body parsing cancels its reader. Only a current, exactly matching result returns `ready`; 401/403 returns `reconnect`, 409 or independent mismatch returns `stale`, other HTTP failures return fixed `unavailable`, invalid input/body returns `invalid`, and obsolete work returns `canceled`. Raw errors and response bodies do not escape through those outcomes. No automatic retries, download, original write or application action exists.

## Executed focused evidence

One focused invocation used the already installed Playwright test runner, with no browser fixture, browser launch or service:

```text
playwright test source_preview_client.spec.ts
6 passed (2.0s)
```

Six tests cover disabled/no-default behavior, exact injected options and selectors, immutable detached output, closed-field/type/size/identity/declaration checks, accessor refusal, independent case/association/session/revision/authority mismatches before dispatch, wrong expected result identities, generation replacement and explicit invalidation, valid held responses after authority change, canceled pending streams, malformed/oversized metadata, fixed HTTP failures and UTF-8 proposal bounds. All requests are in-memory injected functions returning synthetic `Response` objects. No HTTP, browser, source bytes, app mount or server authority was exercised.

A focused strict TypeScript check passed with TypeScript 6's `--ignoreConfig`, `--noEmit`, ES2022/DOM and bundler resolution. The initial explicit-file invocation was refused with TS5112 because the directory contains a tsconfig; adding the documented flag corrected the invocation. No type-check pass is claimed for that initial refusal. The six-test suite ran once with no failed attempt or rerun. No whole-app build was needed for this unmounted helper.

## Remaining integration and handoff

Main owns independent review, delivery/CI and any later route/client mounting. Required dependencies remain a reviewed authenticated URL/transport contract, response no-store behavior at the actual HTTP route, separately computed source/candidate snapshot identity, current caller authority and removal invalidation, plus product feedback/action wiring. Preview success remains metadata for an unapplied, unexecuted and unverified candidate. It cannot imply an applied patch, a verified remediation, source provenance or durable staging.

Native vendor IDE, Monaco, package installation, extension/debugger and full E6 gates remain separate. No product wiring, route/OpenAPI/generated change, dependency, GUI/browser/service, data/DB, credential, network, Git/GitHub or CI mutation occurred. No owned runtime was started. Exact source/test/proof hashes are reported separately to Main; prepared and synthetic verification are not real mounted integration.

## Independent stream-settlement correction

The initial six-test evidence above did not cover unbounded empty/tiny chunk counts or unused streaming bodies on early refusal. Independent review held that source. The parser now retains at most 128 non-EOF chunks as well as at most 8 KiB; zero-byte chunks count toward the same limit, preventing an indefinitely growing retained array on a no-progress stream. The first excess chunk refuses without retaining it.

Every received response is now covered by final unused-body cancellation when its stream is unlocked. Cancellation completion is observed before returning, including wrong media headers, non-200 responses and stale/revoked/invalidated response paths. The existing reader cancellation during parsing/abort and generation/scope checks remain. Injected transport cancellation must still settle; this seam is not a supervisor or timeout implementation.

Two added tests supply endless zero-length and one-byte streams, assert bounded pull counts, observed asynchronous cancellation, released reader locks and fixed invalid outcomes with no metadata. The early-exit regression supplies unfinished bodies containing a private sentinel for wrong headers, 401/403/404/409/503, revoked scope and invalidated generation. Each outcome contains no metadata and returns only after the injected asynchronous cancel callback was observed.

One corrected focused helper invocation: **8 passed in 1.5 seconds**. No browser, app, build, route or runtime was launched; no extra verification suite ran. Original six-test evidence and limitations remain above. Prior exact identities are preserved here: helper `53d84a231824a9288c36ccd458b59637dfc5c2110389bf9bf9731b7df0de4c03`, test `b4a7b84eac68d16d85442a3f08526267744559b289355777796bc1d10ce9ce5d`, and proof before this addendum `8a3015e6184f6f3fb31832e65e60b146d92d84df8d471a1fd71de45db3875cfd`. Corrected hashes are sent separately to Main for independent delta review.

## Final freshness correction

The next independent delta review found that the outer awaited cancellation could still occur after selecting a successful result. The helper now distinguishes unused-body ownership from reader ownership. Once JSON parsing takes body ownership, its reader settlement completes inside `readMetadata`; outer cleanup skips that already-owned body. The final generation and independent current-scope check therefore occurs after the last awaited operation on every ready path. Wrong headers and other unused-body early exits retain observed outer cancellation.

One new regression wraps a valid response reader with deferred final cancellation. While cleanup is waiting, it separately invalidates the client generation and changes the independent authority version, then releases cleanup. Both paths return only canceled/stale with no metadata, and the stream lock is released. Existing chunk-count and unused-body cancellation tests remain.

One focused invocation: **9 passed in 1.5 seconds**. No browser/app/build/live request or extra suite ran. The prior eight-test source hashes were helper `98d8db8d32b7246c2e4ab99679abb18967449802ff3d122cde298b6383a2f975`, test `114357bf9463a024ca453a44e11002c1ca35f22334ab562121d43f97cab6fa5c`, proof `7e25bf43ec1a0079710ad7c2693dd45d503333054f295ecb5fce23c8db3c61dc`; that evidence did not establish freshness after final cleanup. The same three-file scope, default-disabled behavior and integration limitations remain. Corrected hashes are reported separately for delta review.

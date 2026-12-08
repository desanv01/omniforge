# Focused versioned source editor

8 December 2026. This slice adds a bounded source editor and line comparison to the existing authorized artifact workspace. The immutable source snapshot and remediation preview contracts were read and preserved. E6.1's full browser IDE and P10.03's Monaco-specific dependency/integration remain separate.

The existing frontend has React and native browser controls only; no supported Monaco/editor package is installed in its manifest. The implementation uses a labeled native textarea, ordinary read-only text, native buttons, visible focus and responsive pane layout, following targeted UI/UX Pro Max accessibility/async feedback guidance and the existing design. It adds no dependency or lock changes. A later Monaco adoption needs a separately authorized frontend manifest/lock change, exact version/license review and corresponding integration evidence. Full IDE extension/debugger/terminal/lifecycle authority is not conferred by this editor.

## Original and draft boundary

Selecting an artifact exposes the Source revision editor. No source bytes are fetched automatically. Open selected source explicitly reads the complete committed artifact through the existing authenticated metadata/range API, up to 65,536 bytes and 2,000 lines. Current case ID/revision and association/artifact/source identities, revision, digest, size and committed publication must match before and after acquisition. The complete bytes must match the declared SHA-256 and decode as strict UTF-8. MIME does not establish UTF-8 support. Empty artifacts verify the empty digest without requesting an invalid zero-length range.

The original is read only. The mutable draft is separate in-memory text; no original write/upload/apply operation exists. Uniform LF or CRLF and a UTF-8 BOM are preserved when encoding replacement bytes. Mixed line endings, bare CR, unsupported control characters, invalid UTF-8, digest mismatches and unsupported sizes refuse opening. Draft size/line/code-point checks gate comparison and export. Tab leaves the native textarea normally. Reset draft restores the original draft text; Clear editor/cancel discards pending work and local text. Drafts are not persisted across case navigation, artifact changes, refresh, disconnect or reload; the UI explains that export is needed before leaving.

The line comparison marks removed and added rows with explicit labels and line numbers. It is a bounded position-based comparison, not a minimal semantic diff: insertions can shift later rows. All code renders as React text; imported markup is inert. The original bytes/revision are never represented as modified merely because the draft differs.

## Explicit export and shipped validation gates

Export draft proposal (JSON) rechecks current case/association metadata before creating a download. The proposal pins the case and association revisions, artifact/source identity, original digest and original byte length. It contains one full-member half-open replacement edit (`start=0`, `end=original_bytes`), a declared portable relative member path, base64-encoded replacement bytes and candidate size/digest/encoding metadata. Empty originals permit the corresponding `[0,0)` insertion. Path checks are deliberately conservative and do not establish membership in a source snapshot.

No reviewed source-snapshot/remediation-preview HTTP/client port exists in the inspected delivered frontend. Therefore this browser **does not execute** the Python source validator or `preview_remediation`, does not fabricate a snapshot identity and does not claim a validated preview. The export explicitly declares a null snapshot digest, required source-build/preview validation, and application/execution/snapshot validation not performed. A future reviewed adapter must decode the replacement bytes, bind the declared path and original digest to an independently admitted immutable `SourceSnapshot`, obtain its expected snapshot digest, and invoke the shipped `preview_remediation` with an exact `ByteEdit`. That gate's original-bound path/hash/range checks and separate candidate snapshot remain authoritative. No backend route or alternative patch-application engine was invented here.

The JSON is an unapplied proposal transport, not an existing backend DTO or directly accepted source bundle. A downstream import/preview adapter is still missing. Its original/candidate lineage must be retained and reviewed; a candidate is not original evidence, an applied patch or a verified remediation. Explicit download intentionally exports replacement source content; API credentials and private host paths are excluded.

## Authority, cancellation and feedback

Pending work and visible drafts are bound to the current API session, case revision and association metadata. Scope changes, refresh, disabled access or unmount abort and obsolete requests; render-time scope checks prevent stale content from flashing before cleanup. Drafts clear on failed integrity/current-revision verification. Revision conflict has an explicit stale message and refresh action. An unknown/inaccessible 404 uses the existing case-retirement path; 401/403 uses the existing shared workspace auth-loss/reconnect boundary. Raw response diagnostics are never displayed.

One scoped polite atomic status reports progress, empty/unsupported/failure/stale/ready outcomes and draft limits. Duplicate operations are synchronously guarded. Focus moves to the stable editor heading before disabling/removing an activated operation and is not reclaimed at asynchronous completion. Existing Inspector/search, saved layout, investigator and palette behavior is preserved.

## Executed focused evidence

An isolated candidate used the delivered Main frontend, core SDK, optional investigator SDK and installed frontend dependencies. Assigned workspace/CSS matched delivered text before edits; fifty unowned source/generated/configuration/regression files were verified byte-for-byte and frozen in private dependency evidence. No generated code, manifest or lock was edited.

- Strict TypeScript (`tsc --noEmit`): passed.
- Production Vite build: passed, 49 modules; CSS 17.71 kB / JavaScript 308.05 kB (gzip 4.38 / 91.82 kB).
- One installed Edge Playwright invocation: **4 passed in 21.8 seconds**. Two new editor tests and both existing selected-evidence/auth-cache tests passed; no failed attempt or rerun occurred.
- The actual synthetic proposal download was read and compared to expected original pins, exact replacement bytes, candidate digest/length, BOM/CRLF preservation and unapplied/unvalidated markers. All API requests were GETs to existing routes; no overwrite, apply or provider request occurred.
- New coverage includes explicit acquisition, original/draft separation, keyboard focus/Tab, reset and line comparison, inert markup, invalid path rejection, draft UTF-8 byte bounds, empty file, oversized source, invalid UTF-8/mixed newline/hash refusal, changed revision before export, 404/401 retirement, late source response after artifact change, late export response after navigation, empty browser storage, reload clearing and 320-pixel document bounds.
- Existing selected-evidence paging/Inspector and parent-navigation/late-read auth-cache regressions passed unchanged.

Every API response was fulfilled by synthetic browser fixtures. This is not live backend/source-snapshot integration evidence. No real user data, external target, credential, provider, database, dependency installation, WSL, shared service, Git/GitHub or CI mutation occurred. The owned private loopback Vite process was stopped, its session exited and listener absence verified. Temporary synthetic download lifecycle was owned by Playwright.

## Handoff

The five assigned paths are frozen for Main's independent review and delivery. Main owns exact-head CI, actual runtime acceptance and the missing reviewed snapshot/preview adapter. Monaco/full IDE, durable draft/staging recovery, source-tree membership/provenance, semantic diff and patch application/retest remain open; this partial browser journey does not close those checklist gates. Prior evidence and unowned files are preserved.

## Removal-commit lifetime correction — 8 December 2026

Independent review identified that passive effect cleanup left a removal-commit interval during which an old export could still pass its lifetime check. The editor's existing scope reset and cleanup now use a layout effect. Request generation invalidation and abort therefore occur synchronously with removal commit, before a held metadata response can authorize a download from the removed editor. Selection, authority, revision and response gates are otherwise unchanged.

The affected stale-export regression now releases the valid metadata for the exact removed second-artifact editor, rather than an invalid empty object. It waits for that held request's finished/failed settlement, a browser crypto-promise barrier and two animation frames before asserting that no download occurred and the editor remains absent.

Only the affected refusal/late-export browser test was run: **1 passed in 8.6 seconds** (test body 6.3 seconds), using the existing private candidate and installed Edge. The initial four-test/build evidence above is retained; no repeated broad suite or new build is claimed for this correction. Original five-file source/proof copies and the initial freeze manifest/logs are preserved separately. The owned private frontend process was stopped and listener absence verified. No API/data/credential/dependency/Git/CI or shared-source operation occurred. The same missing source-snapshot/preview integration and full-IDE limits remain open for Main's independent delta review.

# Manual local source proposal comparison

9 December 2026. This slice extends the retained focused source editor with an explicit local proposal selection and read-only before/after comparison. It reuses the existing native controls, pane/comparison styles and installed React stack. Source editor and reviewed preview-helper content matched delivered Main before edits. No Monaco package is present and no package, lock, CSS, API, backend, generated client or route was changed.

## Manual flow and source boundary

After the existing editor explicitly verifies and opens a committed source association, the user can choose its exported draft-proposal JSON file and activate Compare local proposal. File selection alone does not read/compare the file. The original text, mutable draft and proposal result remain separate; importing a proposal does not populate or overwrite the draft. The result shows read-only original/proposal panes, original/candidate byte lengths and SHA-256 identities, a declared relative path and position-based changed-line rows with removed/added labels. Empty originals and empty proposals are supported. A line comparison is not a minimal semantic patch.

The comparison uses the already open, locally verified association revision and original text. It checks exact proposal case/revision, association/revision, artifact/source IDs, original digest and original byte length against that independent basis. It verifies original and replacement digests with actual Web Crypto, decoded byte lengths, strict UTF-8, controls, uniform line endings and preserved BOM/newline format. A proposal cannot rebind that basis by supplying its own IDs. Local integrity does not establish a newly checked server grant or current server snapshot membership; observed parent authority retirement still removes the editor through existing guards.

Only the product's own readable exported JSON form is accepted: reserialization must equal the input, including its trailing newline. This conservative gate refuses duplicate keys/alternate lexical forms; it is not a general JSON or source-bundle importer. Closed fields must retain the unapplied/unexecuted/unvalidated declarations and null source snapshot digest. One complete-member replacement edit is admitted. The path is constrained to the existing editor's conservative portable relative-path subset, but remains a declaration awaiting real source-snapshot membership admission.

File size is bounded to 96 KiB before reading; actual string/UTF-8 bytes are bounded after reading. Base64 must be canonical and replacement bytes are capped at 65,536 with at most 2,000 text lines. The result is a detached frozen `local_source_comparison`, with source snapshot validation and application explicitly not performed. It contains no HTML capability, command, execution, download or original-write action. Imported markup renders as ordinary React text.

## Lifetime and accessible interaction

New comparison generations invalidate prior local-file and digest work. Independent source scope is rechecked after the file read and after the final asynchronous digest completion. Clear, cancel, replacement selection, disabled state, parent source change and removal invalidate pending results; component layout-effect cleanup performs removal invalidation synchronously. No late result may restore comparison content for an old source. No token, original, proposal or result is persisted.

The UI has a visible native file label, explicit native compare/clear controls, busy feedback and one polite atomic live message within the section. Tab retains normal native behavior. On explicit comparison dispatch, focus moves from a control being disabled to the stable heading; completion never reclaims later user focus. Clear/cancel returns focus to the chooser. The read-only panes remain keyboard focusable. Existing source-editor status role and draft controls remain intact. Real browser keyboard/focus and viewport acceptance were not run in this offline helper slice.

## Server preview and full IDE remain separate

The reviewed default-off source-preview client is unchanged and receives no transport, fabricated expectation or preview call. Its strict result checker is reused in the focused test to demonstrate that a local comparison is not an acceptable server PreviewResponse. No server URL or authenticated expectation is inferred from the selected JSON. That client still needs a reviewed authenticated port and independently obtained source/candidate snapshot identities before later product integration.

The local comparison does not call `build_source_snapshot` or `preview_remediation`. Those shipped source-membership, lineage and remediation-preview validators remain required before claiming an admitted server preview. There is no apply action and no claim of execution, effective remediation, provenance or durable recovery. Full E6 still needs the selected browser IDE adapter, independently admitted engine/extension bytes, controlled process/IPC/terminal/network scope, real extension/debugger workflow and restart/lifecycle proof. Monaco requires a separately released dependency/manifest/lock change and verification; it was not silently replaced or declared complete here.

## Executed focused evidence

One installed Playwright helper/render invocation, with invented content and no browser fixture or service:

```text
playwright test source_proposal_comparison.spec.ts
7 passed (2.1s)
```

The seven tests cover matching BOM/CRLF and empty before/after cases; immutable original basis and detached result; all independent original/case/association pins; closed export format, duplicate-key/non-export encoding and unsafe path refusal; wrong candidate identity/bytes/BOM, invalid UTF-8/control/newlines and size/line limits; pre-read and actual serialized-byte bounds; valid held proposal refusal after replacement, invalidation, removal and authority change; freshness after deferred real digest settlement; and React static rendering of inert script/image-looking text plus labeled native read-only controls. The local result is rejected by the reviewed strict server-preview metadata checker. No real server expectation or authority was supplied.

A focused strict TypeScript check of the new model and component passed with installed TypeScript, ES2022/DOM, bundler resolution and React JSX. There were no failed attempts or reruns. No whole-app build, browser keyboard test, live API or mounted server-preview journey is claimed. Editor integration is a narrow import and child component rendered only while the original is verified and visible.

Exactly five assigned paths changed: new model, new component, narrow `source-revision-editor.tsx` integration, one new helper/render spec and this proof. Reviewed preview client, source validators, existing controls/styles and unowned data are preserved. No generic shell/extension execution, network, app/service/browser launch, installation, credentials, DB, Git or CI mutation occurred. The offline test process exited; no owned service remains. Main owns independent review, grouped required CI and subsequent real browser/server acceptance. Exact hashes are reported separately.

## Exact proposal wire correction

Independent product review identified that native `Blob.text()` removes a leading UTF-8 BOM and replaces malformed UTF-8 before the JSON round-trip check. The original seven-test evidence did not establish exact file-wire admission. The model now reads through `Blob`/`File.arrayBuffer()`. It captures and bounds the declared file size before reading, then requires an actual ArrayBuffer with exactly that byte length and the same 96 KiB cap. Fatal UTF-8 decoding preserves the leading BOM for inspection; BOM-prefixed JSON is explicitly refused before parsing/canonical comparison. Source-content BOM handling inside an admitted replacement remains unchanged.

The native-file regression uses actual Blob and File objects for positive exact-export bytes, a UTF-8 BOM prefix, an invalid leading byte and a truncated trailing multibyte sequence. Refusals expose no comparison. Existing pre-read size tests now use byte readers and additionally reject a dishonest returned byte count. Held-read tests release ArrayBuffers and preserve cancellation/scope checks after byte read; the deferred actual-digest freshness test remains unchanged.

One changed focused invocation: **8 passed in 2.4 seconds**. No app, browser, provider, network or build was launched, and no unrelated source changed. Prior source identities for the seven-test evidence were model `2c6ef71307a45c0d42ec7f2cbdedb9a3b8b652feb394054e032249992d4fea50`, test `69bc90c2114d439d05a6ea97ed7ace156398a52c4653c586f771e2f30c91fcfe`, and proof `17f8cf0eb8ff8f628e301c00375a17b1d2db2041cc8e835f91c31d2b1c305413`. Corrected hashes are sent separately for Main's independent delta review. All earlier integration and real-browser verification limits remain open.

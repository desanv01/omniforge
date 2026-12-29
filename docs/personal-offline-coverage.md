# Personal offline coverage

This map separates focused backend checks from the packaged walkthrough. Paths below are relative to `rebuild/tests/contracts/`. The focused run passed 30 tests with synthetic inputs, in-memory records, in-process HTTP and scripted adapters. Other named suites are references to existing coverage. The run did not exercise a browser, shared database, live identity, external peer, editor, lab or capture runtime.

## C2 · Cases and Defense

`workbench/test_passage_access.py` verified two distinct origins for identical 42-byte UTF-8 files with CRLF endings. Exact search returned four hits, including B line 3 at bytes [28, 40). See also `workbench/test_documents.py` and `detection/test_defense_{scenarios,exclusion_review,unknown_rows,case_reports}.py`.

In the package, check empty and populated history, creation, cancellation, duplicate names, separate uploads, full-text paging, switching and access loss. Compare eight synthetic events. Expect baseline and candidate counts of 3/2/2/1 and 2/1/3/2 in true-positive, false-alarm, true-negative and miss order, with recall of 75% and 50%. Inspect P3, N2, exclusions, unknowns, corrections, reruns and redacted Markdown and JSON.

## C3 · Review

Existing references include `review/test_{links,browser_import,source_links,relations,edits}.py`. In the package, reopen [48, 60) and [85, 97), decline then admit the training HAR, verify 302 and 200 and inspect the export for response bodies. Recover a lost list reply and scan result. Check line four, byte lookup, findings, named selections, both relationship ends, diagram, table and activity. Resume a draft, refuse stale review, publish once and restore original bytes at revision 2.

## C4 · Research, findings and evaluation

The focused correction test in `workbench/test_portable.py` checked citation identity, required reasons, terminal deletion and expiry history, and refusal of forks or an equal-byte origin swap. Existing `workbench/test_passive.py` and `workbench/test_evaluation.py` cover contrary evidence, independent retests, evaluation and rollback.

Verify original reopening, high-to-low review, self-retest refusal and separate samples 2 and 3 in the package. Check replay and shadow with two of three evaluated, one excluded and one unknown filter. Editing the filter must invalidate confirmation. Verify holdout closure before evaluation, eligible lexical-v1 promotion, regression-v1 refusal, inconclusive detection, unchanged exact-v1 tasks and document rollback to exact-v1.

## C5 · Tasks, editor and integrations

The focused run included `workbench/test_tasks.py` (`TaskServiceTests`), `workbench/test_ide.py` (`LeaseTests`) and the overlapping outbound confirmation test in `workbench/test_connections.py`. It covered cancellation before start, uncertain publication, sealed receipt checks on status and retry, grant rotation, expiry during publication, and one restricted copy followed by rollback. The reviewed change ends with `Review complete` and a final newline. Seven scripted failures left delivery and cursor unchanged. Overlapping confirmations produced one stored delivery and one cursor advance.

Check actual reconnect, receipt digest, cancellation, inbox, pause, revoke, cleared confirmations, inbound status and the remaining training panels in the package. Concurrent database writes and optional runtime qualification require separate evidence.

## C6 · Access and export

The focused passage route test simulated grant rotation after slicing but before release. It withheld the text with 409, refused stale access and allowed reopening under the new grant. In `workbench/test_diagnostics.py`, a simulated final authorization failure returned 403 without a download, consumed the approval and kept the refusal detail out of the next preview.

Record real revocation on an open disposable case separately from simulated refusals. Check workspace isolation, disabled identities, logout with Back and an old link, fresh login, and any provisioned one-use recovery proof, retirement and replay refusal. Keep password recovery separate from database restore. Dismiss the support preview, reauthorize and compare downloaded bytes with the redacted preview. Verify portable v5 excludes drafts and paired recovery restores them. Cover empty, malformed, oversized, canceled, slow, denied and offline states.

## C7 · Unavailable features

The focused cached-observation test in `review/test_example.py` verified the release hold before replay and preserved saved recordings. See also `workbench/test_profile_boundary.py`. Keep new observations disabled. Check the visible dependency, scope and fallback in the package for the built-in reader without an editor, browser without a viewer, local identity without SSO and fixed local tasks without a lab.

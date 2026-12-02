# Core storage portable run report composition proof

Assignment: OF-P04-CORE-STORAGE-PORTABLE-REPORT-COMPOSITION-A. Date: 2 December 2026.

`bind_run_portable_report_storage(connection, principal, run_id, *, read_evidence=None)` composes the approved authorized portable report capability with the existing stored timeline reader. It captures the exact PrincipalContext principal UUID/token digest and fixed nonzero run UUID at binding, then exports a bounded explicit window through the same caller-owned live READ COMMITTED connection. The authorized report and portable report source dependencies remain unchanged.

The existing storage implementation was factored into a private shared binder. Its original AUTHORITY_SQL and PAGE_SQL constants, authority/page logic, watermark/cursor/sequence validation, result closure and metadata-only RunEvent construction are reused directly for both timeline and portable export. Neither SQL constant was duplicated or changed. The public timeline binder keeps its original `(connection, principal, run_id)` and `execute(*, after_sequence=0, limit=25)` interfaces and existing errors/query sequence. Portable export adds no route, schema, workflow or generated-source edit.

The shared authority callback positively checks exact closed False, invalidated False and READ COMMITTED before guarded reads, and selects the current principal/token/grant/run relation. Result closure failure remains a refusal. The report capability performs those checks before and after timeline projection, before/after evidence selection and at final serialized output. Missing/foreign runs, revoked grants, rotated tokens, invalidation and unavailable current authority discard the result. The page's original gate and metadata window remain one SQL statement snapshot; repeated READ COMMITTED authority decisions are not a transaction-wide atomic authorization guarantee. Final authority is checked at the output decision, without claiming it cannot change afterward.

Evidence is never acquired implicitly. With no explicit trusted evidence port, only a report with no requested location IDs is admitted. A caller may explicitly supply `read_evidence(context, fixed_run, requested_ids)`. The port receives a fresh PrincipalContext with the same captured principal/token values and a fresh fixed run UUID; mutation of the original context after binding cannot select a different SQL or evidence scope. The port must independently authorize each returned requested evidence location for that exact caller. It returns the existing AuthorizedEvidenceSelection, whose scope/ref coverage checks remain in the approved capability. A run grant does not grant unrelated evidence access. Authorized omitted IDs remain missing; no fallback path, body acquisition or case-wide coverage claim is added.

Only the canonical metadata report is returned, retaining explicit cursor/next_after/has_more/partial boundaries, missing/unverified references and the existing terminal/cleanup/claim/completeness limitations. No raw event payload or evidence body is selected or disclosed. The caller owns connection creation, transaction/lifecycle, statement timeouts and settlement if a driver close fails. This binder does not acquire, reconnect, close, commit or roll back the connection and cannot preempt a synchronous callback.

## Executed focused synthetic evidence

One focused run used the existing installed backend Python environment with rebuild PYTHONPATH and bytecode disabled:

```text
python -B -m unittest tests.contracts.investigation.test_authorized_portable_report_storage tests.contracts.investigation.test_run_timeline_storage -v
Ran 18 tests in 0.035s
OK
```

Eight new composition tests pass, covering shared exact parameterized metadata SQL and result closure; partial/resumable output; explicit same-principal evidence selection and missing omissions; immutable captured scope despite original context mutation; denied/foreign/current-token authority; revocation or invalidation after composition; dead connection/isolation guards and page-result invalidation; empty/ahead windows and invalid selection coverage; and unchanged timeline interface/query sequence. The ten preexisting timeline-storage contract tests also pass unchanged, including metadata/SQL shape, current context, cursor/watermark, grant/token refusal, cleanup failures and invalidation at guarded stages. All connections/results were fake; no DB operation occurred. There were no failed attempts, corrections or suite reruns.

## Prepared PostgreSQL proof — not executed

`tests/integration/core/run_portable_report.py` exposes exactly PortableRunReportCoreProof with an initially None engine. Main must inject a dedicated migrated disposable PostgreSQL engine explicitly, then load that class. It reuses the accepted timeline fixture's admission/setup and original-row/schema/pool preservation checks without inheriting or accidentally discovering that fixture's test methods. Import has no engine/config discovery, standalone runner or DB operation. Synthetic rows are preserved for Main inspection; no destructive cleanup is added.

Its three prepared tests cover stored payload-free partial export and resume with read-only snapshots, same-principal evidence-port arguments and missing references; foreign/missing runs and wrong current token; and a separately committed grant revocation after composition but before final disclosure, with exact grant restoration and before/after snapshot checks. It creates no provider, worker or scheduler execution. The fixture was syntax-parsed with ast.parse only, without import or execution. This is preparation, not PostgreSQL evidence. Main owns the actual engine/runtime window, fixture execution, connection/pool settlement and interpretation of actual results.

Exactly four assigned paths are frozen: the shared storage source, focused synthetic test, prepared PostgreSQL fixture and this proof. No other source, user data, credentials, shared schemas, routes, workflows or generated files were changed. No actual DB/API, service/runtime, provider, network, install, Git or hosted operation occurred. Independent review, integration, required CI and actual PostgreSQL proof remain Main-owned. Hashes are reported separately and no operation remains active.

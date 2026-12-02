# Bounded supplied legacy-case archive batch

Assignment OF-P12-BOUNDED-CASE-ARCHIVE-BATCH-A, 2 December 2026.

`apply_legacy_case_archive_batch(records, *, apply_port)` accepts an exact tuple
of exact immutable `LegacyCaseExport(source_system, source_id, created_at,
original_bytes)` records. It performs no acquisition, path discovery, database
access, credential input, service start or persistent ledger operation. The
explicit trusted callback binds the merged single-case application's current
principal, engine and artifact root externally. Its keyword interface is
`apply_port(original_bytes=..., source_system=..., source_id=..., created_at=...)`.
It must implement the merged `apply_legacy_case_archive` contract and return an
exact `LegacyCaseApplyOutcome`. No default port or fallback engine is provided.

## Admission and ordered execution

The entire tuple is captured before projection or any port invocation. At most
16 records, 256 KiB per original export and 1 MiB aggregate are admitted. Source
system, source ID and supplied creation timestamp are exact strings capped at
100, 19 and 32 characters respectively. The existing `project_legacy_case` is
reused to validate every export's UTF-8/JSON shape, supported identity/time,
bounded title/objective and deterministic destination. As in the existing dry-run
admission, NUL in mapped text or unmapped field names refuses before execution.
Duplicate source identity or duplicate candidate destination refuses the whole
batch, even when bytes are identical. Limits and all within-batch source/destination
collisions are checked before any callback. Existing database collisions remain
the single-case operation's responsibility; this adapter does not read a database
or pre-attest current authority. Invalid admission raises one fixed public error
after dependency exception handlers, without their cause/context or diagnostics.

After successful admission, callbacks run synchronously in original input order,
once per admitted item until the first stop. Exact immutable bytes and admitted
source/time fields are passed; no title or body is copied to the returned report.
The single-case receipt is checked for its exact class, applied/pending status,
boolean replay flag, nonzero case/association/artifact UUIDs, expected deterministic
case ID, source identity, mapping version, SHA-256 and byte length. Only selected
primitive receipt fields are copied; no receipt metadata method is invoked.

Returned applied/pending statuses and replay flags are observations of that
trusted callback at return time, not independent durable verification. Association
and artifact identities are accepted from that trusted port; the adapter does not
reconstruct or duplicate its durable journal. The report keeps earlier returned
receipts unchanged after a later failure. Pending stops with `pending_item`.
A malformed receipt stops with `invalid_port_receipt`; ordinary callback failures
stop with `port_failure`, and control interruptions stop with `port_interrupted`.
The current attempted item is conservatively uncertain in failure/interruption
cases, since an effect may already have occurred. No exception text, traceback,
raw callback return or possibly partial IDs are reflected. Every later item is
`not_attempted`; it receives no callback. There is no automatic retry, compensation,
rollback or continuation after a pending/uncertain item.

Control interruptions raised inside a port are intentionally converted to a fixed
incomplete result, preserving prior receipts rather than losing batch observations.
The caller must inspect `stop_reason` and retain the original supplied records
for authorized inspection/replay. This synchronous adapter cannot interrupt a
hanging callback or guarantee return after process death. External supervision,
operation ownership and persistence remain caller duties. Actual process-crash or
power-loss recovery is not established by raising a synthetic interruption.

Repeating the supplied batch invokes the same single-case inputs again. Its
existing durable source marker governs repeat safety; the adapter exposes
`replayed` transparently and creates no competing ledger. A pending item may
recover through that port on an explicit later invocation, allowing later items
to be reached. A previous result remains immutable and is never rewritten to
suggest it had succeeded earlier. Concurrent apply, authorization and storage
settlement are delegated to the merged operation.

## Metadata and evidence

The frozen result contains ordered index/source/candidate/hash/size/status and
selected UUID/replay metadata only, with fresh canonical ASCII JSON capped at
64 KiB. Exact admission caps also bound these fields before execution. Raw exports,
titles, questions, unmapped values, credentials and private paths are omitted.
No claim of batch atomicity, complete migration, provenance authenticity or cutover
is made: `atomic=False`, `complete=False`, `whole_migration=not_attested`,
`cutover=not_attested`. Even `all_supplied_items_observed_applied` names only the
finite supplied set and trusted-port observations. No inaccessible legacy state
is acquired or inferred.

One focused fake-port suite ran in the existing installed phase1 interpreter,
with sibling rebuild PYTHONPATH and bytecode disabled:

```text
python -B -m unittest discover -s omniforge-rebuild/tests/contracts/migration -p test_legacy_case_archive_batch.py -v
Ran 7 tests in 0.034s
OK
```

These seven passing checks cover input order and transparent replay; immutable
metadata and raw-body/title omission; whole-admission no-callback refusal including
late invalid records and duplicate sources; injected destination collision; exact
16-record/256-KiB-per-record/1-MiB-aggregate boundaries; pending stop and explicit
later replay; ordinary failure and control interruption preserving previous
receipts; and malformed/uninitialized/wrong-identity/hash/status receipts stopping
before later calls. They exercise the real supplied-export projection and typed
single-case outcome with fake callbacks only. No DB, actual publisher/reader,
representative service fixture or physical interruption was executed. No failed
attempt, correction or repeated suite occurred.

Only the three assigned batch module/test/proof files were created. Existing
source, user data, private evidence, dependencies, Git and canonical coordination
were untouched. No integration blocker was found: a trusted bound wrapper over
the shipped single-case function supplies the exact callback signature. Main owns
independent review, integration, intended-head CI and a later representative
disposable fixture. Those acceptance and actual-runtime gates remain open.

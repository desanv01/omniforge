# Application-owned settled checkpoint store proof

Assignment: OF-E1-APP-OWNED-CHECKPOINT-STORE-A. Date: 2 December 2026.

The exact reviewed E1 dependency is settled_investigator_checkpoint.py, SHA-256 c007997a1366002de1ba0adfc3c165c43b3fc547c0ab161f094ef8f223c917ba. Its metadata admission is not a continuation lease and explicitly reserves a future atomic state-use port. Initial source inspection stopped before implementation at the missing session/body-ledger/consume ABI. Main then explicitly released the synthetic ABI below within these three new paths. No production session mapping was inferred.

## Released synthetic ABI

operation_id is the sole synthetic session key. SettledCheckpointStore accepts only an exact caller-owned isolated sqlite3.Connection with default plain row/text factories and no active caller transaction. It never constructs a database connection, discovers a path/configuration or closes the caller's connection. The caller must supply a genuinely private isolated resource and exclusive connection ownership; markers/schema checks are not authentication or proof of filesystem confidentiality.

New storage is installed only when the connection has no user schema, application_id zero and user_version zero. Existing storage requires the exact application marker, version 1 and both exact fixed table definitions. User-schema enumeration uses a literal sqlite_ internal-name prefix rather than SQL LIKE underscore wildcard behavior; unrelated names such as sqliteXretained cannot hide from ownership checks. Unexpected tables/views/triggers/schema/markers refuse instead of adoption or repair. No cleanup or deletion operation is provided by the store.

The private checkpoints table stores immutable receipt rows and a consumed bit; heads records one checkpoint ID/generation per operation. Initial generation must be 1. Replacements require exactly previous generation plus one (maximum 16), unchanged binding digest, increased step/call ordinal and nondecreasing cumulative integer usage counters. Duplicate checkpoint identity refuses. A replacement may supersede an unconsumed prior head; old records remain private and cannot be consumed as the current head. This is a trusted synthetic publication rule, not proof that an actual provider round occurred.

`record_settled(receipt, body)` re-admits exact public receipt/Usage/Measurement shapes, requires settled and step equal to usage.calls, and invokes the existing public receipt_digest validation. Body must be exact immutable bytes, 1 through 128 KiB, with SHA-256 equal to state_sha256. It privately persists a versioned canonical JSON envelope containing the detached receipt/usage metadata and public receipt digest, at most 16 KiB, plus an independent envelope SHA-256 and the body. Original bounded measurement provenance is retained privately in the envelope; the E1 public receipt digest retains its existing provenance-normalization meaning. Numeric counters and unknown measurements are not reinterpreted as execution or accounting operations.

Publication runs in a write transaction, updates the head and re-reads/verifies the stored row before producing a detached CheckpointQuery. It returns metadata only after commit. Missing bytes, wrong state hash, unknown/in-flight/unresolved/canceled settlement and inconsistent original receipt/ledger refuse. Store identity does not substitute for binding/authority validation in E1's outer admission layer.

`observe(query)` begins a bounded read transaction, loads the persisted checkpoint and real current head, reconstructs the envelope into public receipt/usage types, recomputes the public digest and canonical envelope, verifies envelope/body hashes and row identities, and compares the entire reconstructed query. It never returns a selector echo. A stale but still unconsumed saved row can report the actual newer verified head so the existing E1 admission detects staleness. Missing/corrupt/unverified or already consumed rows refuse. A successful AppCheckpointObservation reflects only persisted settled metadata, not physical cleanup or execution authority.

`consume(query, *, current_authority)` begins BEGIN IMMEDIATE, verifies exact stored query/head/generation/unconsumed state, and calls the mandatory fresh current_authority(detached_actual_query). Only exact True admits use. The caller must implement a fresh full-scope authority observation from trusted context; a digest, stored principal binding or earlier SettledContinuationAdmission is never accepted as that grant. The callback must not use/commit the store connection. No authority default, provider call or framework callback is supplied.

After that observation the store rechecks transaction presence, persisted body/ledger and exact current head. An exact SQL compare-and-consume updates only the matching unconsumed row. ConsumedSyntheticState contains immutable private bytes, the reconstructed query and envelope digest, and is returned only after successful commit. It is explicitly synthetic operation scope, execution not_performed and fresh authority observation not a lease. It contains no provider executor or usage-replay operation. A second consumer cannot obtain bytes, and consumed observations cannot be reused to admit continuation.

## Bounds, transaction ownership and failures

Storage permits at most 64 checkpoint rows, 16 synthetic sessions, 4 MiB aggregate body bytes, 128 KiB per body and 16 KiB per canonical ledger. The main database page ceiling is 8 MiB; SQLite per-connection value/SQL/parameter limits are finite and busy_timeout is zero. There is no unbounded contention retry. SQLite may use its normal rollback-journal mechanics; the page ceiling is not a claim of an OS-wide disk/memory/time sandbox or power-loss confidentiality. Private file protection, actual connection isolation and external authority remain caller responsibilities.

All SQL and schemas are fixed, with parameterized selectors. Owned cursors close. Operations refuse a caller's preexisting transaction instead of committing or rolling it back. Ordinary errors and interruption settle only a transaction this handle actually began. Commit uncertainty, unexpected transaction termination or unconfirmed rollback conservatively latch the handle and release no bytes; the caller retains connection settlement ownership. A known rollback can leave the row unconsumed for a fresh explicitly initialized handle and fresh authority decision. Store.close only disables this handle, never closes/deletes the caller's resource. Reentrancy through this store handle is refused.

Public ordinary refusals are one fixed CheckpointStoreError raised outside dependency handlers with no supplied message/context/cause or selector/body diagnostic reflection. Private frame locals are not a secure execution boundary. The SQLite connection and authority callback are trusted application capabilities; this source does not isolate hostile in-process code or establish revocation across an external authority database and private SQLite transaction.

## Executed genuine SQLite evidence

The first focused import used the lightweight scheduler environment and stopped before any SQLite test: FastAPI was absent, an indirect dependency of the reviewed E1 module. No dependency was installed and no test success was counted. The existing backend environment supplied that already-installed dependency.

With rebuild PYTHONPATH and bytecode disabled, the backend environment ran:

```text
python -B -m unittest discover -s omniforge-rebuild/tests/contracts/investigation -p test_settled_checkpoint_store.py -v
Ran 9 tests in 0.107s
OK
```

A final source inspection tightened the schema ownership filter from LIKE to literal-prefix GLOB, with a fixed sqliteXretained regression. Only the same focused module was rerun: **9 tests in 0.090s, OK**. There were no SQLite assertion failures or unchanged retries.

The nine tests use real standard-library in-memory SQLite and one newly created temporary synthetic database. They cover private body/envelope persistence and public E1 admission; denial despite an earlier admission, fresh exact-True authority inside the transaction and committed once-only return; real changed head/generation and cumulative ledger refusal; wrong selectors/missing/corrupt body with no echo; envelope checksum/version/generation reassessment; settled-state/body/row/page ceilings; ordinary authority failure, KeyboardInterrupt rollback and actual SQLite COMMIT denial through a test-only authorizer with conservative handle latch; unknown usage remaining null/unknown and caller connection ownership after close; unowned schema/caller transaction preservation; and actual competing consumers on two independent connections, with one blocked by the first write lock and one total committed consumption. The temporary file path is verified inside the fixture's temp parent, both connections close and that owned file is removed; no recursive or external cleanup is performed.

Only infra/investigation/settled_checkpoint_store.py, its new focused test and this proof were written. All bytes, principals, receipt metadata and usage were newly invented synthetics. No production DB or existing fixture data, environment/configuration, credentials, provider, network, child process, framework, WSL, install, Git or shared source was accessed or modified. Main owns independent review, future framework composition and live product mounting. This is genuine synthetic application-owned storage evidence, not actual framework recovery or production continuation acceptance. Exact hashes are supplied separately; no active transaction, connection or temporary resource remains from the tests.

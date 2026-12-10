# E5 durable local recovery receipt spend port

## Existing-file custody review delta

Initial source/test/proof freeze before this correction:
`D402102BA2F12753F924B78819CCBE44B5675B136131EB4C87432282A618E662`,
`D2FAC36E0BCA1EF35A86A4D3F3B8DA31449AC890AFB8AC84556C5614F49DDE24`,
`D9EE89706920970FCBA16E1E87C7D22A54BA9AA5C309A8C93D3C706287F3124A`.
The initial14-test history below is retained. Independent review held existing-file
custody because symlink/schema checks alone did not exclude a hard-linked valid
database alias. The candidate now admits only one-link regular non-reparse files
under the admitted directory identity before SQLite access and pins the database
device/inode identity for the adapter lifetime. An OS read descriptor is held
across each SQLite handle, with name/descriptor identity checks before/after open,
admission and close. Both handles settle together on success/failure.

Status: **DEFAULT OFF / SYNTHETIC TEMPORARY SQLITE CUSTODY PROOF ONLY**.
This is independently usable metadata spend/replay custody. It is not a local
authenticator, OS proof verifier, recovery transition or issuance capability.
All results report authenticated=false and authorization_granted=false.

## Scope and shipped receipt contract

Current9December control resumes approved implementation with the prior cutoff
expired. The approved E5 checklist still requires actual logout/revoke/recovery
and backend-isolation proof. Only new `owner_recovery_receipt_store.py`, its one
focused contract-test module and this proof are owned. Existing recovery/session,
application, repository/migration/schema, dependency and credential source files
are unchanged. No existing owner/session or credential operation is invoked.

The shipped RecoveryRequest/LocalRecoveryReceipt provide sufficient closed
metadata for a **spend port**: request/process IDs, exact owner/issuer/subject/
client/revision/epoch/purpose, original request lifetime, receipt ID, digest and
receipt lifetime. The adapter accepts those exact types and does not implement
`verify_local_and_consume`. A constructed receipt DTO proves no local authority.
There is no missing metadata field for this custody operation. The missing
integration is an independently admitted OS/app authenticator and proof-verification
adapter; adding a caller verified Boolean or new proof field would not establish
that provenance. That authenticator must own genuine verification and invoke this
spend port before returning an admitted receipt through the separate recovery
boundary. No authority is released by recording metadata here.

## Explicit local custody and fixed scope

`DurableRecoveryReceiptSpend(directory, scope=..., enabled=False, capacity=128,
clock=...)` requires an explicitly supplied absolute owner-controlled directory.
Disabled construction/spending opens no files/database or clock. The directory
is never automatically created or discovered from configuration/environment.
Enabled use rejects noncanonical directory paths and symbolic-link database/guard
paths. File names are fixed: owner-recovery-receipts.sqlite3 and
owner-recovery-receipts.pending. This is private owned storage, not the shared
application schema or a production credential store.

RecoveryReceiptScope pins one exact owner UUID, issuer, subject, client, revision,
epoch, process generation and sole prepare_local_owner_recovery operation. All
values reuse existing strict validators. Capacity is1–1024. Canonical scope and
capacity are persisted and must match on reopen. Different owner/client/version/
generation/operation cannot reuse the ledger; it does not automatically repin,
reset or move storage to bypass a mismatch.

Initialization creates a fresh file exclusively. Existing files are first opened
read-only and admitted by application ID, exact two-table schema, no extra
trigger/view/index, one bounded scope row and exact canonical scope bytes. An
unrelated database is refused without modification. The local schema has only
receipt_store and receipt_spends, with unique receipt ID, presentation digest and
request ID. No migration or destructive reinitialization API exists.

The private directory, ACL, local filesystem and absence of malicious concurrent
file replacement are explicit owner preconditions. Path validation is not an
OS authorization grant or adversarial filesystem proof. POSIX creation requests
0600; Windows depends on inherited private-directory ACLs. No global OS setting,
trust store, encryption key, credential enrollment or ACL change is made.

## Canonical metadata, expiry and bounded replay

`spend(receipt, expected_request=...)` detaches primitive validated keys before
calling its clock or doing I/O. Exact returned receipt scope must match the
independent expected request and configured scope, including generation, purpose,
revision and epoch. Request lifetime is positive and at most120seconds; receipt
issuance/expiry must be contained within that original lifetime. Canonical64hex
digest and nonzero UUIDs are required; claims/dicts/Boolean/private bytes are
unsupported. There is no presentation or proof parameter.

Stored metadata is bounded4096bytes/row, ASCII canonical sorted compact JSON,
with finite UTC values serialized as exact float-hex strings. Scope/IDs/timestamps
and the one-way presentation digest are stored; original presentation, proof,
secret, credential, signer or session token bytes are never accepted or stored.
This is private metadata, not encryption or proof that arbitrary caller strings
were honestly classified as nonsecret by the trusted assembly.

Current UTC must be within the receipt lifetime before the transaction and again
before insertion. After COMMIT it must remain nondecreasing and unexpired before
recorded can be returned. The last committed UTC high-water is persisted and
regression is refused across reopen. Receipt spending is not permission to act
later: the recovery boundary still performs its own fresh clocks/authority checks.

BEGIN IMMEDIATE plus unique receipt/digest/request constraints make one spend
atomic. Duplicate receipt identity, reused digest or reused request is refused,
including across actual connection close/reopen. Spent rows are never pruned,
even after expiry; full capacity refuses new records. There is no retry, refresh,
expiry-based replay erasure or capacity enlargement during reopen. Capacity bounds
row count and per-row metadata; physical SQLite page/index/journal overhead is
additional, not a claimed4096-times-capacity hard file-size limit.

## Commit uncertainty and deterministic cleanup

The adapter uses shipped stdlib SQLite, explicit transactions, DELETE journal,
synchronous=FULL, memory temporary tables, trusted_schema=OFF and a250ms SQLite
busy timeout. Its connection is settled/closed in each operation; no handle is
retained across calls. It has no network, child or background service.
[Python3.11 transaction control](https://docs.python.org/3.11/library/sqlite3.html#transaction-control),
[SQLite rollback-journal atomic commit](https://www.sqlite.org/atomiccommit.html).

Before any new database initialization/spend write, an exclusive pending marker
is created, flushed and file-fsynced. It contains only one fixed format marker,
no receipt/owner/proof/presentation bytes. It is removed only after the known
transaction outcome and connection close settle. One process-local nonblocking
gate bounds reentry; the exclusive marker also rejects other live instances.
Observing a marker means uncertain_or_busy, never implicit permission to erase it.

Any write/commit/close/settlement exception latches the instance and preserves its
marker, returning commit_unconfirmed without a spent-success result. It does not
guess whether COMMIT persisted. Reopen also refuses while that marker remains,
even when direct test inspection shows a committed row or no row. An interrupted
initialization is likewise not silently repaired. A post-COMMIT clock/expiry
failure retains uncertainty and cannot become a new authorization receipt.
Known replay/capacity/clock/expiry refusals roll back and close before clearing
their owned marker. No automatic marker-removal/reconciliation API is supplied.

Main must separately authorize reconciliation/custody retirement when a marker
remains. Markers can also describe active work, so the adapter does not assume a
crash or force another owner to stop. SQLite's filesystem locking/fsync/hardware
assumptions remain required. The marker file is fsynced; a portable directory-entry
flush, cold-power-loss, damaged filesystem, adversarial snapshot rollback and
forensic-erasure guarantee are **not proved** here. In particular Windows directory
flush/ACL/storage qualification needs an actual selected-profile proof before
production use. The observed guarantee is conservative fault-injection and replay
refusal across real close/reopen on the synthetic local test filesystem.

## Actual one focused temporary-SQLite verification

Capture61c033, exit0: **14 passed in0.834seconds**, SQLite3.53.1 from the existing
core interpreter. The isolated/no-site/no-bytecode launcher used only explicit
sibling source and installed an audit denial for socket.connect, socket.bind,
subprocess.Popen, os.system and os.posix_spawn before tests. No install or optional
JOSE/secret/credential source was needed. This is one focused module, not a new
whole-suite or CI result.

The tests create and remove only their own temporary directories/SQLite files.
They exercise real SQLite commit, constraints, rollback, handle close/reopen and
two joined unit-test threads. Receipt DTOs and UTC clocks are synthetic; they are
not locally authenticated receipts. Commit fault injection is private to the
new adapter's commit helper: one fault before actual COMMIT and one after actual
COMMIT. Both retain the guard, latch the object and refuse reopening; real SQL
inspection confirms respectively zero/one stored row without clearing quarantine.

Coverage: disabled before storage/clock; canonical bounded metadata and private
byte-marker absence in actual files; unique receipt/digest/request replay;
owner/client/epoch/revision/generation/operation pins; malformed timestamps/digest;
expiry; capacity retaining expired evidence; two-handle concurrent one winner;
both unknown-commit branches; existing marker; byte-preserving unrelated-database
refusal; extra-trigger refusal; persisted UTC regression; precommit expiry rollback
and postcommit expiry uncertainty; fixed redaction and no proof/authenticator API.
No test failure/retry or previous suite rerun occurred.

All connections/threads settled and test temporary directories were removed.
No actual local authenticator, account, existing data, provider/issuer, private
presentation/proof, credential store/enrollment, owner session operation, shared
schema, application mount, Git or CI mutation occurred.

## Existing-file custody delta: actual evidence and limits

One changed focused module run44a53c: **16 passed / 1 environment ERROR**,
17total in2.362seconds. The failing setup was actual os.link creation, denied
with Windows access-denied in the sandbox-owned temporary directory before the
hard-link test called the adapter. This was not a product refusal failure and
was not skipped or promoted to a green full-suite result.

The supported scoped require_escalated route was accepted for **only** that
disposable hard-link method, with the same isolated/no-site/no-bytecode source
launcher and socket/bind/child/system/spawn denial. Capture19d9a9: **1 passed
in0.034seconds**, exit0. There was no source change between those invocations and
no unchanged full-suite/CI retry. Temporary test files/handles settled in both.

The real hard-link case creates an exact valid owned SQLite database, links its
inode into a second owned directory, and requires both new alias construction and
the original adapter's spending to refuse. SQLite connect is instrumented to
fail if called and is asserted unused, proving refusal before readonly or mutable
SQLite access. Both names retain identical original bytes and no guard is created.
The file is not unrelated-schema camouflage: its content is the valid admitted
ledger. No actual credential/owner/OS-auth data or production file is used.

The other new cases passed in the changed module: replacing the admitted file
with a byte-identical valid database under a different inode is refused by the
original adapter before SQLite access, preserving both owned originals; fake
file-stat metadata checks refuse FIFO/directory, multiple links, Windows reparse
attributes and unknown inode identity. Existing replay/uncertainty/scope/capacity
and unrelated-file preservation cases remain green in that same run.

The candidate checks canonical directory ancestry and refuses symbolic/reparse
components. It pins the admitted directory's device/inode, requires exact regular
single-link non-reparse database/guard metadata and known database device/inode,
and compares path lstat to an opened OS descriptor fstat. That descriptor remains
held across the SQLite handle; name/descriptor identity is checked before/after
open, before admission queries and at close. Descriptor and connection cleanup
are paired on failures as well as success; identity uncertainty retains the
existing conservative outcome/marker behavior.

This is a private-directory custody admission guard. CPython SQLite still opens
by filename; the code does not claim descriptor-bound SQLite access or immunity
to an adversary replacing directory entries at arbitrary instruction boundaries.
Exclusive trusted directory/ACL custody remains required, as do the previously
recorded power-loss/rollback/reconciliation qualifications. Unsupported file
identity/link/reparse information is refused, not guessed or admitted. No shared
schema, authenticator or recovery authority is added by this correction.

## Handoff

Main owns independent review, delivery and any selected-profile proof. Concrete
remaining dependencies are private directory/ACL/local storage qualification,
independently verified OS/app local actor and receipt proof, durable custody
reconciliation policy, and a separately admitted assembly which invokes this
closed spend port and the existing recovery boundary with fresh authority/expiry.
Real credential custody, persisted recovery transition and any new session
issuance remain separate approved operations. No metadata field or recorded
result may stand in for those proofs. E5 actual recovery stays open/default-off.

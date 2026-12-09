# Application-owned SQLite routing checkpoint adapter

Implemented opt-in adapter, no default mount. Only new files
services/api/providers/routing_checkpoint_sqlite.py,
tests/contracts/providers/test_routing_checkpoint_sqlite.py and this proof.
Gateway/accounting/answer/journal/credential/store/schema/workflows unchanged.

SQLiteRoutingCheckpoint borrows an exact caller-owned sqlite3.Connection on one
file immediately inside an explicit owned root. It refuses active transactions,
attached databases, symlink root/file, wrong root and changed path device/inode;
POSIX additionally checks current UID ownership and no group/other write. The
application must provision the connection and root as trusted owned resources:
path checks do not attest a kernel SQLite file handle against hostile same-user
replacement before construction. No path discovery, production DB selection,
connection acquisition or credentials are implemented. Connection close belongs
to the caller. A current_scope(run, revision, round) callback must freshly return
exact True at each transaction boundary, including after commit. It is an
app-owned authority port, not a caller flag presented as independent evidence.

Explicit create provisions one dedicated routing_attempt_checkpoints table and
one operation UUID/revision/round row; insertion refuses existing scope reuse.
The immutable baseline bytes are stored beside the canonical snapshot. This is
not the shared application journal or a migration. Reads/commits use begin
immediate, busy_timeout100ms and synchronous FULL. Expected/replacement and
stored snapshot bytes are bounded65536, revalidated with existing restore and
required canonical serialization, run/revision, budget and profile manifest.
Reads cap returned columns before decoding. Snapshots contain metadata only.

Exclusive pending calls require exactly one newly appended pending original
attempt and canonical global call/reservation bounds. Transactional comparison
requires current==expected; equal already-existing replacement never grants a
second dispatch. Finalization preserves the same key/prefix/reservations with
nonshrinking charges; identical settled metadata replay returns exact bytes
without another update. A new non-dispatched final metadata row is allowed but
grants no spending. SQL update additionally compares expected bytes and requires
exactly one changed row. Acknowledgement is returned only after commit and fresh
scope/path checks. Exact result bytes satisfy the accepted RoutingCheckpoint ABI.

Any transaction/commit/post-commit failure or control interruption poisons the
adapter unknown. A still-owned active transaction receives one rollback attempt;
commit is never retried. Post-commit freshness failure deliberately cannot claim
rollback or absent spend. The adapter rejects further use; a fresh adapter may
read persisted state, but persisted pending still blocks a new RoutingCheckpoint
mount and stale baseline CAS cannot grant redispatch. This is conservative local
commit handling, not provider-outcome recovery. Invalid metadata before entering
a transaction performs no SQL mutation; the wrapping checkpoint still poisons
its own call on refusal.

Observed focused run on existing Python:

    python -B -m unittest tests.contracts.providers.test_routing_checkpoint_sqlite

4 tests passed in0.244 seconds, explicit propagated process exit0, no failures.
Every test created a fresh owned TemporaryDirectory/database, registered all
borrowed connection closes before directory cleanup and settled them successfully.
The contention test uses two actual SQLite connections: winner commits pending,
loser reads that pending and competes from the same original baseline during
winner's fake-provider callback. Loser refuses before its provider, winner calls
once and finalizes. A third reopened connection validates one final row and exact
canonical charges/known31 input tokens. This is deterministic interleaving at the
claim boundary, not parallel-thread stress evidence.

The ambiguity test revokes scope precisely after pending commit (outside the
transaction), verifies unknown adapter and zero provider calls, reopens the
actual database and observes durable pending. Restart mount and a stale baseline
attempt both refuse redispatch. Timeout fixture records a local3-second expiry,
permitted fallback within global10 seconds, two final rows and exact settled
replay without metadata change. Remaining test refuses stale scope and foreign
root before provider control. The fake store uses only invented synthetic values;
no actual credential access occurs. No live provider, network, production DB,
model runtime, app default mount, shared journal, Git or workflow action occurred.

Remaining ownership: Main/application must provision a private SQLite root/file,
connection lifecycle, initial baseline and operation/round identity; bind actual
current persisted grants/configuration to current_scope; select finite outer
cancellation/deadline supervision; and integrate canonical attempt Usage into
answer/journal in place of duplicate wrapper charges. The callback itself must
be bounded; this synchronous adapter cannot preempt an unresponsive authority
port. SQLite FULL commit/close/reopen is observed for these specific temporary
resources, not power-loss/storage qualification or default deployment acceptance.
Pending restart requires an authoritative reconciliation policy, never blind
provider retry. No new current-profile authority or live execution permission is
conferred by a matching snapshot or byte acknowledgement.

Frozen source SHA256:
`ae841e908fcb6e03703690e23f79664e1c000fdf635abc6c1898c5810de4bbe9`.
Frozen test SHA256:
`caf63e1f24084e61bdd2d110698c4bc26523139a30795c014ddbf8c92b3087c9`.
Stop at independent review; Main owns delivery and mounting.

## Transaction custody correction

Review identified that a current_scope callback could rollback a new pending
claim and return True, leaving no durable row despite positive acknowledgement.
The adapter now installs a savepoint witness immediately after begin immediate,
before transactional freshness callbacks. After the final precommit callback it
requires an active transaction and releases that original witness; rollback or
rollback/rebegin removes it and refuses. No callback runs between witness release,
exact canonical row verification and commit. Create/read/CAS all verify their
expected returned row before commit, then requalify scope and require no newly
opened transaction and exact bytes again after commit before acknowledgement.
Postcommit scope/mutation failure remains unknown, never retried.

The callback receives only operation UUID/revision/round, never the live SQLite
connection. Caller still owns that connection and must not expose it to unrelated
concurrent writers or deliberately forge internal savepoint operations. This is
transaction custody checking for a trusted application scope observer, not a
security boundary against arbitrary hostile Python with connection access.

Actual one focused changed suite:6 tests passed in0.292 seconds, explicit process
exit0, no failures. Added real SQLite regressions have the precommit freshness
observer rollback and return True, then rollback/rebegin and return True. Both
refuse before fake provider, poison the adapter and reopen to the unchanged empty
baseline. Another observer changes bytes after pending commit and returns True;
postcommit verification refuses acknowledgement with no provider call and unknown
disposition. Existing two-connection exclusive claim, settled replay, fallback,
scope and unknown-restart tests passed in the same run. All connections and owned
temporary directories settled. No app mount, actual provider or Git occurred.

Corrected source SHA256:
`f9518f676ca5b45b1ce11df1f3ac218b90f631317b102d3d62f50e29063ed74e`.
Corrected test SHA256:
`2dde59f24b25bd7f682c29b2fd4f5ec357ea61549ee4ed5912fa8a4366383c10`.
Same three-path scope; frozen for independent delta review.

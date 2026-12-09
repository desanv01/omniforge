# Opt-in original-attempt checkpoint gate

Source preparation and actual owned SQLite/fake-provider evidence. Changed scope:
existing adapters/models/routing_gateway.py and new routing_checkpoint.py,
tests/contracts/providers/test_routing_checkpoint.py and this proof. Existing
accounting, answer, journal, credential/store, locks and workflows stay untouched.

Gateway.complete now accepts optional checkpoint, default None. Default callers
retain existing behavior. With a port, the published conservative pending row
must receive exact True acknowledgement before entering the provider. Authority,
cancellation/deadline and remaining timeout are refreshed after the blocking
checkpoint. Every final attempt row is acknowledged before success publication
or another destination. A refused/missing/ordinary failed acknowledgement yields
checkpoint_unknown and no subsequent dispatch. Control exceptions propagate with
the existing ledger and secret cleanup. Pending admission failure retains its
conservative row even though provider control was not reached: it represents
uncertain admission, never proof a request actually reached a provider. Such rows
must not be refunded/replayed blindly. Final commit refusal can leave a final
in-memory row and pending durable row; unknown disposition blocks continuation.

RoutingCheckpoint composes existing Snapshot/reconcile/Usage, bound to one exact
run/revision/round and original Budget/profile manifest. It refuses mounting over
an existing same/later round or unresolved pending records. Before admitting a
new pending row, cumulative calls/charged reservations must fit the canonical
global budget. Final reported overruns remain persistable, preserving actual
accounting rather than rejecting the evidence. Rows finalize with original keys;
repeated identical prefixes are replay-safe, not new spending.

The injected trusted app commit port receives expected and replacement bounded
snapshot bytes. Its contract is atomic compare-and-swap OR exact existing-value
replay, followed by durable commit, returning the exact replacement bytes only
after commit. No bool, stale bytes, arbitrary receipt or returned model counts as
acknowledgement. Any exception, malformed/missing ack, failed CAS or control
permanently marks that checkpoint object unknown; it cannot retry. A lost ack
after durable commit leaves recoverable pending bytes, not permission to send.
This port is trusted persistence authority, not proof that arbitrary adapters
actually fsync. There is no storage implementation or network/client here.

Observed verification: focused checkpoint module plus existing gateway module,
22 tests passed in0.200 seconds, process exit0 explicitly propagated. Five new
tests exercised actual fresh owned temporary SQLite transactions and fake ports:
pending visible by reopened connection inside each provider callback; two induced
fallback dispatches/four commits and same-row final state; identical replay with
no additional write; refusal/exception/control before provider; actual stale CAS;
commit then lost ack with restored pending denying restart; final-commit failure
retaining durable pending and stopping fallback; and default gateway success.
The17 existing gateway regressions passed unchanged in the same run.

After adding the cumulative pending-admission cap, only its new affected test ran:
1 test passed in0.026 seconds, exit0. It proves a small canonical budget refuses
before any commit or fake-provider call. Inventory is now6 checkpoint tests;
no final combined23-test result is claimed. No test failures occurred. All SQLite
connections close explicitly with contextlib.closing; each database belongs to
one TemporaryDirectory and is removed after handles settle. No application or
production DB, live provider, credentials, model runtime, network or Git used.

Remaining mount dependency: the app must provision a single operation-owned
run/round identity and budget, an actual transactional durable CAS adapter and
current profile authority, and mount this opt-in checkpoint for each operation.
This adapter does not authenticate arbitrary supplied snapshots or reconcile
ambiguous real provider outcomes. Its restart path refuses persisted pending;
authoritative reconciliation remains required. Existing answer still counts a
wrapper transport call and cannot consume routed rows: app/journal integration
must replace that duplicate charge with canonical accounting, never sum both.
SQLite fixture acknowledgement demonstrates only the specific tested port's
commit/close/reopen behavior; it is not app crash/power-loss recovery acceptance.
Finite wall-time/cancellation during blocked persistence needs an app-owned
bounded adapter; this synchronous seam cannot preempt a blocking callback.

Frozen SHA256:

* routing_gateway.py: `50b19829b4c93d2381a8000d22751b97bd42b1bfa9b3c4e959336ad514cea9b1`
* routing_checkpoint.py: `c1e5f0ca9ecff9e969b4074c821b4302864972bb17aaf2a4102302fb680191fa`
* test_routing_checkpoint.py: `74a5895f194ffa60eaaea133ed34c2e479a8b27f07bb98654777338e149d9e3f`

Freeze for independent review; Main owns app mounting and delivery.

## Final-ack authority and exclusive-pending corrections

Independent review identified that final persistence could revoke authority or
consume the remaining attempt deadline before response publication, and that
equal-value pending replay could let two callers claim the same dispatch.
Earlier evidence above remains historical and did not cover these windows.

After final acknowledgement the opt-in gateway now rechecks current authority,
cancellation and the absolute attempt deadline before success or retryable-error
fallback. Failure exposes no successful response or next dispatch; the persisted
final row and its exact original usage/error remain immutable. Terminal typed
provider errors still keep their no-fallback disposition. Default checkpoint=None
behavior and existing gateway tests remain unchanged.

The commit port ABI now explicitly takes keyword exclusive. A new pending row
requires exclusive=True: transaction must compare current to expected and acquire
the expected-to-replacement transition; equal existing replacement is NOT an
acknowledgement of a fresh dispatch claim. The checked adapter requires a pending
candidate to add a new record, so same-adapter pending replay also refuses.
Final/settled metadata uses exclusive=False and retains exact idempotent replay
without acquiring a dispatch. This requires the trusted app CAS adapter to enforce
the exclusive flag atomically; ignoring it violates the interface contract.
The SQLite fixture enforces it under begin immediate in the same transaction.

Actual one focused local run: checkpoint and existing gateway modules,25 tests,
passed in0.710 seconds with explicit process exit0. The new final-ack matrix
changes authority, cancellation or time to the exact3-second attempt deadline
after committing the final row, for both success and retryable failure. Every
case preserves one finalized durable spend and blocks response/second provider.
The competing-caller fixture commits the winner's pending row, invokes a second
gateway/checkpoint from the same original snapshot before returning the winner's
ack, and proves the loser refuses the equal existing pending bytes with no fake
provider call. Winner dispatches once, canonical snapshot has one final row,
and settled replay adds no write/dispatch. This is deterministic interleaving at
the transactional contention boundary, not a thread-scheduler stress claim.
All previous checkpoint/default gateway tests passed in that same run; temporary
SQLite handles and directories settled explicitly. No actual provider, app DB,
schema/shared journal, network, Git or workflow operation occurred.

Corrected gateway SHA256:
`340ed26135a3bee33e35b4dc6841472dd6f2335a53d8740ed86d7190586f7508`.
Corrected checkpoint SHA256:
`8326b7319ed5144ce7049fb02d04ab29986f407d9bace5c7a74aa61992739089`.
Corrected test SHA256:
`50a49165b51b801b234909834933d5729d71ce275ad091d8ce1495a3f2809f8c`.
Same four-file scope, independent delta review and app mounting still required.

## Preserve already-observed local timeout fallback

The previous final-ack check also refused a legitimately configured fallback
when the attempt had already expired locally before persistence. The gateway
now captures pre-ack timeout disposition AND its last observed monotonic time.
Only provider_timeout with observed time at/after the attempt deadline uses
the global deadline for the post-final-ack check. Fresh authority and global/
destination cancellation still apply. Other attempts retain the local check,
so a deadline newly crossed by persistence refuses. A provider timeout code
returned early without observed local expiry does not acquire this exception.
No clock is reset, terminal typed outcome changed, or finalized spending edited.

Actual focused checkpoint+gateway run:27 tests passed in0.489 seconds, exit0.
Added checkpointed local-timeout fixture reaches3 seconds before final ack,
takes exactly one explicit fallback within global10 seconds, and persists both
final rows with known total18 input tokens. Companion case exhausts global time
during final ack, refuses fallback and retains exact finalized spend. Earlier
final-ack revocation/cancellation/new local-timeout and exclusive-claim matrices
remain in that passing run. Then the pre-ack predicate was tightened to require
observed clock expiry in addition to the timeout code; only the added affected
early-provider-timeout/new-local-expiry test ran and passed in0.040 seconds,
exit0. No combined final28-test pass is claimed. All handles closed and owned
temporary resources settled. No actual provider/app/Git operation occurred.

Corrected gateway SHA256:
`e3843644638ce7150c02672c443e0d313c83608a50c759b4684ad7f4b8ad1cd9`.
Corrected test SHA256:
`6cd76fcb8b51d643a1982c0af1079c9e232be422ca9c7b88daf4dbaac8d548b4`.
Checkpoint source stays `8326b7319ed5144ce7049fb02d04ab29986f407d9bace5c7a74aa61992739089`.
Freeze for independent review within the same owned file scope.

## Undispatched initial global-timeout correction

Review identified the pre-ack timeout predicate could read an unassigned attempt
deadline when the first global check expired. Each iteration now initializes its
deadline to None; pre-ack local expiry is evaluated only for an actual dispatched
attempt with opt-in checkpoint and initialized deadline. No other behavior changed.

One focused regression ran both default and checkpointed paths with clock0 at
operation start and10 at the first global check, before attempt deadline setup.
It passed in0.024 seconds, process exit0: original provider_timeout remains in
the undispatched attempt, calls/charges/known input are0, no credential retrieval
or provider call occurs. The checkpointed path retains its existing single
metadata acknowledgement for that undispatched final record. No pending dispatch
claim or provider port is entered. No other tests or actual provider/app/Git ran.

Gateway SHA256:
`98cffd0ea3df66b36cf7358ab37c736f2d5edcd57b2de0d4a60004140532cd94`.
Test SHA256:
`946394f5f79c40b7ef101f2566b43e32fb78db2f9f7e7cf5ef4a02367cf69425`.
Checkpoint module unchanged. Same source/test/proof scope; frozen for review.

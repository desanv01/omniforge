# Settled investigator continuation admission — metadata only

Assignment: OF-E1-SETTLED-INVESTIGATOR-CONTINUATION-CONTRACT-A, 2 December 2026.

## Delivered boundary

`services/api/providers/settled_investigator_checkpoint.py` prepares a pure
application-owned admission boundary shared conceptually by the current P03
runtime and a future explicitly selected graph experiment. Neither is wired to
it here. `admit_settled_checkpoint` returns `SettledContinuationAdmission` metadata
or a fixed `CheckpointAdmissionError`; it has no restore/resume/tool/provider,
publication, cleanup or persistence operation.

Existing exact `Budget`, `Usage`, `Measurement`, `PrincipalContext` and
`SelectedEvidence` primitives are reused. A current PrincipalContext is local
input only; no bearer or token digest is included in persistent receipt metadata
or returned admission. Full Case includes objective/private data, Profile includes
credential configuration, and the diagnostic Reservation is restricted to its
two-round diagnostic protocol: none is misrepresented as a general investigator
checkpoint. Existing P04 synthetic Run contracts are unchanged.

The explicit binding holds fixed nonzero operation/principal/case/profile UUIDs,
case/profile revisions, canonical unique selected revision/hash/size metadata,
the existing validated budget, original start/deadline milliseconds and exact
policy/prompt/tool/adapter digests. The deadline duration may not exceed the
original wall budget. Selection uses the shipped bounds: at most 32 items,
1–128 KiB each and 1 MiB aggregate. No raw objective, message, tool body,
credential, grant or saved authority boolean is stored.

A bounded receipt binds checkpoint ID, operation, generation, settled provider
round ordinal, binding digest, opaque app-owned state UUID/digest, settlement
classification and detached usage metadata. Digests use domain-separated sorted
JSON, capped at 32768 bytes. Identity hashes are integrity/scope checks, not
signatures or access capabilities. The provider-round ordinal must match
Usage.calls and leave at least one call allowance. Charges/reservations/known
subtotals are strict nonnegative integers; charged values cannot fall below
reservations or reported metadata, and input/output/call/tool limits cannot be
expanded. A continuation cannot reset usage or the original deadline.

Measurement unknown/estimated/known state is validated using the shipped DTO.
The original free-text provenance is not persisted/projected by this metadata
boundary: it is replaced with a fixed application-owned-provenance notice.
Known subtotals and unknown totals remain distinct. Known settlement can therefore
retain unknown reported usage and unknown cost while preserving full charges;
unknown settlement itself is never admitted. Underlying per-request accounting
verification belongs to the required app-state proof port.

## Mandatory current ports, without a fabricated persistence implementation

All three trusted ports are explicitly supplied and have no defaults:

- `current_authority(principal, binding) -> exactly True`: freshly validates the
  complete fixed principal/case/selection/profile/version/budget/deadline scope
  using existing authority owners. Metadata or framework state cannot grant it.
- `observe_state(query) -> AppCheckpointObservation`: observes the current
  app-owned persisted head, verifies the actual private state body digest and
  receipt/accounting ledger, and reports current settlement, in-flight effects,
  unresolved effects and cancellation. The query includes exact operation,
  checkpoint, generation, step, binding/receipt/state identities and digests.
- `now_ms() -> strict bounded int`: owner-supplied current clock in the same
  epoch/units as the original persisted deadline. No fresh timeout is granted.

Missing ports fail `unavailable`; no receipt-only admission exists. Current
authority and deadline are checked before observation and again before return.
The proof must match the exact current head and full query. In-flight/unresolved
counts must be exact zero, cancellation exactly False and settlement exactly
`settled`; absent, truthy/coerced or uncertain values fail closed. Old/foreign
head, generation, state, receipt or scope cannot be re-adopted by changing only
the caller's supplied metadata. Arguments sent to ports are detached copies;
validation/projection use captured scalar snapshots, preventing callbacks from
redirecting the internal binding or mutating validated output afterward.

The returned admission contains only query, next ordinal, detached usage/budget
and the original deadline. It is an observation, not a lease or an executable
continuation token. It has no authority callback, message state, reader, locations
or citations. Repeated metadata admission is not one-time consumption. A future
actual state-use port must atomically revalidate/consume its current head, verify
private bodies/read receipts and reacquire live authority before any action.
No deserialized `seen` collection or search candidate becomes citation authority.

## Concrete missing persistence/continuation port

The delivered `answer.py::answer` still keeps messages, seen reads, counters and
monotonic start inside a whole synchronous call. Its `checkpoint()` is only a
deadline/cancellation check. There is no shipped body-store/current-head/settled
ledger observer or atomic continuation consumer for it. `case_answer` composes
current authority but has no step-state restore API. P04 RunBudget has zero
provider budgets and synthetic output semantics; its event replay and completion
receipt are not a provider conversation checkpoint.

Accordingly **no production `observe_state` implementation is supplied**. An
owner cannot satisfy its documented obligations merely by constructing the DTO
from the query or echoing a framework checkpoint. Backend must separately own
the persisted settled ledger, actual state digest verification, concurrent head
semantics and consumption/restore port. This slice fails closed without that
explicit trusted port and does not substitute a receipt DTO for persisted
continuation. Actual graph and restart work remain blocked on that prerequisite
and an accepted application step boundary.

## Focused executed synthetic evidence

Existing interpreter, bytecode disabled:

```text
python -B -m unittest tests.contracts.providers.test_settled_investigator_checkpoint -v
```

One focused run: **12 tests passed in 0.050 seconds, process exit 0**.

The synthetic app-store observation is fixed independently before requests;
changing supplied receipt metadata cannot redefine its head by echo. Tests cover
successful bounded detached metadata, mandatory missing ports, foreign current
principal, changed operation/case/revision/selection/profile/budget/deadline/
version pins, stale checkpoint/state/receipt/head generation, all uncertain
receipt classifications, live in-flight/unresolved/canceled/unknown proof,
strict booleans/integers, unknown measurement preservation, exhausted original
budget/deadline, expiration during observation, initial/post-observation authority
denial and exceptions, missing/corrupt proof, fixed error redaction, and mutation
of callback arguments/validated proof after capture. There are no body reads,
state restores, actual journal writes, dispatches or cleanup operations in tests.

## Scope and limits

Exactly the three new assigned files changed; existing P03/P04, routes/schema/
lock/generated source and unrelated files stayed read only. No endpoint, new
tool, framework integration or alternate model/Run contract was added. No
framework install, DB/provider/credential/network/app/WSL/Git or external runtime
operation occurred. Only synthetic pure contract code was executed.

The live ports are trusted capabilities whose provenance cannot be proved by a
metadata DTO. Fresh observations are not atomic revocation leases, cancellation
does not prove physical cleanup and a hash does not establish state ownership.
Unknown settlement always refuses. Main owns independent review and a later
backend storage/step-port release; actual framework recovery acceptance remains
open.

## Independent review P2 correction

The initial 12-test/0.050-second result above is preserved as original evidence.
Independent review held a callback taxonomy boundary: `observe_state` could raise
an exact or subclassed CheckpointAdmissionError and escape through the internal
validation exception branch, including forged code/message/diagnostic data.

Callback invocation is now isolated in its own try/except. Every ordinary
Exception sets only a failure flag; after that handler exits, the boundary raises
a fresh fixed `unavailable` refusal. It neither inspects callback diagnostics nor
inherits the callback exception's `__context__`, cause, notes or custom fields.
Actual returned-proof validation remains in its separate block, preserving the
internally produced stale_checkpoint/not_settled classifications. No production
store, authority semantics or continuation behavior changed.

One focused corrected run using the same command: **13 tests passed in 0.055
seconds, exit 0**. The additional regression raises an ordinary raw error, an exact
trusted-looking error, an exact error with forged code/message, and a subclass
whose string conversion itself raises. All carry synthetic private notes/custom
diagnostics. Assertions require a distinct exact base refusal, fixed unavailable
code/message, no cause/context and no copied diagnostics/notes. Original fake-port
coverage and metadata-only/storage/actual-runtime limits remain unchanged.

Only the same three owned files changed for this correction. No shared source,
real runtime, framework, store, authority, DB, provider, credentials, network,
installation or Git operation was added.

## Returned-proof taxonomy correction (v3)

The original 12/0.050 and direct-callback-corrected 13/0.055 receipts above remain
preserved. V2 review found a second route: the returned observation/query capture
still shared a public CheckpointAdmissionError passthrough with trusted internal
verdicts. A malicious metadata copy/equality hook could therefore forge that
exception class/code/message from inside capture.

Returned-proof validation now assigns only local trusted verdict literals in its
guard. Every ordinary capture/validation exception sets `unavailable`; no public
exception class is passed through. Exactly one fresh fixed refusal is raised
after leaving the guard. Genuine current-head mismatch and uncertain settlement
still select stale_checkpoint and not_settled separately, also without context
or cause. The previously separate ordinary callback-invocation guard is retained.

Observation and query capture require their exact DTO classes and exact plain
`dict` storage, bounded to the precise declared field count. Dictionary subclasses
are rejected before copy hooks. Every key is required to be an exact ordinary
string before hashing, equality or field lookup; colliding custom keys are not
invoked. The snapshot is then taken through plain dict.copy. Query scalar checks
and copied UUID head comparison remain inside the validation guard.

One focused changed suite: **15 tests passed in 0.085 seconds, exit 0**. New fake
regressions supply exact observation/query DTOs with malicious dictionary-copy
hooks and an exact dictionary containing a colliding custom key. Hooks would
raise exact/subclassed public errors with forged code/args/private notes/custom
diagnostics. Tests prove the hooks are rejected without invocation and the
result is a distinct exact fixed unavailable refusal with no context/cause or
copied diagnostics. A separate positive regression verifies genuine stale head
and unresolved settlement retain fresh expected classifications.

No additional source path, production store, authority or execution behavior was
added. All prior metadata-only, missing-storage, no-actual-continuation and
no-runtime/shared-source/Git limits remain in force. Main retains acceptance and
the actual application storage/graph boundary remains open.

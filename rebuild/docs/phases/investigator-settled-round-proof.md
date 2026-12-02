# Real investigator settled provider-round boundary

Assignment: OF-E1-INVESTIGATOR-SETTLED-ROUND-A, 2 December 2026.

## Baseline and scope

Before editing, sibling `services/api/providers/answer.py` and delivered PR165
`rebuild/services/api/providers/answer.py` were byte-identical at SHA-256
`5e5bbe66241b9c3528fcd3de599eb6118ec1e92b21d358b8b7da07a7c1ad715a`.
This comparison and baseline were reported to Main before modification.

Only the assigned answer module, new
`tests/contracts/providers/test_answer_settled_round.py` and this proof changed.
Existing provider tests were preserved. PR164 admission and the separate
synthetic SQLite store were not edited, imported as a state implementation, or
used to claim persistence. No framework/dependency lock or app/route/SDK/schema
change was made.

## Actual shared step implementation

The existing answer loop body was moved into internal
`_advance_answer_round(state, context, profile, budget, *, store, transport,
clock, artifact_listing, evidence_search)`. Public `answer()` keeps its signature
and initializes one private state with the original clock start, then drives that
same primitive until an existing terminal/failure ProviderResult. No test wrapper
or duplicate model/tool loop implements the behavior.

Each primitive invocation advances at most one real provider dispatch. The
original path still validates configured profile/current authority, reserves
input/output, acquires and clears the secret in its finally scope, counts the
dispatch, records known/unknown reported usage, reconciles charges and executes
every nested admitted read-only tool from that response in original order.
There are no new tools, provider clients, automatic retries or parallel calls.
Default, artifact-list and explicit search branches all execute through the
same extracted implementation.

`None` is returned only for a completed charged tool round, after all nested tool
results, reported usage/charges and exact read provenance are settled. Added cut
guards check profile/current authority and cancellation/original deadline before
snapshot preparation, then current authority/cancellation/deadline again before
releasing the snapshot. A revoked reader outcome or authority/deadline change
during snapshot preparation therefore cannot produce a settled continuation cut.
These checks are in addition to existing dispatch/tool/final-answer boundaries;
they are observations, not an atomic grant lease or physical-request interrupt.

Terminal/failure results latch on the state and are not retried. A propagated
BaseException preserves the original propagation behavior but marks the private
state unsettled, so another advance refuses rather than treating an interrupted
round as settled. Partial dispatched usage stays unknown where no report arrived;
secret cleanup still runs. In-progress/non-concurrent use is required; a round in
progress or unsettled state is not an eligible cut.

## Data-only in-memory continuation

`_AnswerRoundState` stores the original monotonic start, scalar counters,
bounded per-dispatch known/unknown measurements, exact successfully-read UUIDs,
plain JSON transcript, scope integrity digest and terminal/data lifecycle flags.
It stores no SecretValue, raw credential, credential-reference object, callback,
profile/context/store/transport object, connection/handle, live clock or saved grant.
The scope digest covers the fixed case/policy/objective/admitted-location metadata,
profile identity/revision/configuration, original budget and enabled tool schemas.
Only the digest is retained, not the profile reference/configuration used to
calculate it. The digest confers no authority.

Later advance receives fresh explicit dependencies and reconstructs current
locations/capabilities; a changed case/profile/budget/admitted provenance cannot
silently re-adopt the state. Current authority is still required at each round
before any new dispatch and at publication. Search/list candidates never enter
the admitted location map or successfully-read set. Final citations continue to
require a successfully read location with matching expected digest.

Nonterminal state is bounded by existing budgets: <=16 dispatched measurements,
<=128 read UUIDs, a 64-character integrity digest and a plain JSON transcript no
larger than the original total input allowance (<=1,000,000 bytes). A transcript
alone exceeding that total cannot fit a later request and fails budget rather
than returning an oversized cut. Nested call counts/argument sizes/tool-byte
reservations and terminal Answer bounds remain the existing constraints. Repeated
reference to a terminal result is not fresh publication authority.

This state is private trusted application memory, not a deserialization format or
untrusted-input API. The original monotonic clock domain must be retained across
same-process cuts. No disk format, public restore, atomic consume, process
restart, graph checkpoint, or saved citation-authority restoration is implemented.
Integrating a persistence/graph boundary still needs separately reviewed storage,
version/freshness, accounting and publication ownership. Do not construct this
internal state from a framework checkpoint or treat its fields as persisted proof.

## Focused executed evidence

Existing interpreter, bytecode disabled:

```text
python -B -m unittest tests.contracts.providers.test_answer_settled_round tests.contracts.providers.test_provider -v
```

Initial implementation: 41 passed in 0.754s. After the snapshot-release
freshness regression: 42 passed in 0.692s. After the propagated-interruption
unsettled guard: **final exact source 43 tests passed in 0.659 seconds, exit 0**.
These are 10 new round-boundary tests plus all 33 unchanged affected provider
tests. No other suite was executed.

New evidence proves:

- Public answer drives the real shared primitive twice using the same state;
  the test observes calls rather than emulating a loop.
- Cut after a real charged exact-range tool round, then later advance using the
  original state/start and fresh ports. Canonical payloads, transcript ordering,
  reasoning_content, final answer and complete usage equal the normal driver
  exactly; two model calls and one read, no duplicated dispatch/read/charge.
- All nested reads in one provider response finish before the cut, with exact
  cumulative bytes, tool-call ordering and cleared secrets.
- Revocation, original deadline exhaustion and cancellation after a cut cause no
  additional provider call, secret lookup or reservation; no answer is returned.
- Revocation during the read and revocation/expiry during transcript snapshot
  prevent a cut, retain partial charges and clear secret buffers.
- Unknown first-round usage remains unknown with known subtotals and full
  reservations; reported output overrun leaves only the actual remaining 436
  tokens on the next request rather than resetting a 512 allowance.
- Changed case/profile/budget or admitted locations denies before another call.
  Returned settled state is data-only and transcript-bounded. Failure latching
  prevents retries; propagated interruption cannot be advanced as a settled cut.

Existing affected tests retain range validation/citation correctness, closed wire
parsing, fixed failures/partial usage, call/input/output/tool budgets, secret
clearing, cancellation/deadline, optional listing/search gating, metadata-only
candidate behavior, mixed tool charging, cursor behavior and authority checks.
Their HTTPS test mocks the stdlib connection; no network request occurs.

## Limits and handoff

All provider/store/read ports and responses were synthetic. No real provider,
network, DB, credential/OS store, framework, WSL, install, service or Git operation
occurred. Source-only proof limits remain: this establishes a real in-memory P03
step boundary and preserved focused behavior, not durable continuation, atomic
settlement, physical cleanup, crash recovery or an actual framework comparison.
Main retains independent review/integration and the next storage/graph decision.

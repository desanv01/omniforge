# Explicit case investigator composition

case_answer composes the shipped answer entry point with opt-in artifact listing.
include_artifacts defaults False; the default delegates without touching a supplied
connection/principal or enabling listing. No route or automatic database capability
is added. A true opt-in requires server-owned PrincipalContext, the read-only context's
exact UUID case and an open, non-invalidated caller-owned READ COMMITTED connection. Invalid bound
inputs return fixed forbidden with zero dispatched calls before store/model use.

Composition copies principal identity/token digest and case into fixed snapshots,
calls the real shipped bind_artifact_list and wraps its callable in CaseArtifactListing
using the same fixed case passed to answer. It does not implement a new grant policy.
Caller must construct profile/evidence contexts for this same authenticated principal;
ReadOnlyContext itself carries no inspectable principal field. Structural validation
cannot establish that arbitrary externally supplied callbacks represent that identity.

Caller retains connection acquisition, transaction and lifetime ownership throughout
the synchronous answer and must prevent concurrent connection use. Composition checks
closed=False and invalidated=False before observing isolation: an invalidated wrapper
can remain open yet reacquire a DBAPI connection through the isolation getter.
The getter is not a side-effect-free attribute read: PostgreSQL dialect isolation
observation may issue SHOW and clean up an idle preflight observation transaction.
This preflight precedes answer authorization, cancellation and its measured clock.
The wrapper makes no explicit acquisition, isolation-change, commit, rollback or
close call; it does not claim the dialect getter performs no connection/transaction
I/O or cleanup. Binder retains fresh principal/token/case checks, published-only
page/cursor projection and error behavior. Profile authority/cancellation, shared
tool budget, range/citation boundaries and secret-value clearing remain in answer.
Listing metadata alone never authorizes citations or new range locations.

Focused command from sibling root:

```text
python -B -m unittest discover -s tests/contracts/providers -p test_case_investigator.py -v
```

Synthetic tests exercise the actual composition/binder/answer with a fake connection
returning only supplied synthetic metadata, fake store and scripted transport. They
check same fixed principal/case parameters, default opt-out, invalid inputs/isolation,
grant refusal, foreign-case projection, revocation/cancellation during page, no new
citations, cleared values and caller lifecycle ownership. SQL strings are observed by
the fake only; no database or network is reached. No real credential lookup, provider,
service, dependency or Git operation. Existing routes/binder/contracts/answer remain
unchanged. Actual core connection integration, live behavior and native interruption
are separate gates; synchronous callbacks do not establish atomic grant revocation.

Executed once with the existing prepared interpreter:6tests passed in0.031s,
exit0. No failed/repeated run. Independent Main review/delivery remains pending.

## Invalidated connection correction

The original6test result is preserved above as v1 evidence. A new deterministic
regression supplies closed=False/invalidated=True and an isolation getter that must
never run; it asserts fixed forbidden, zero store/transport work and no connection
execute calls. No actual dialect/database observation is executed by this fake test.

Corrected module:7tests passed in0.045s, exit0. Then strengthened the invalidation
regression with an external getter-call counter (an assertion thrown inside the
getter could otherwise be caught by the wrapper), and reran only that changed case:
1test passed in0.001s, exit0. Implementation unchanged after the module run. No
failed tests or unrelated repeats. Exact final test asserts the counter stays empty.

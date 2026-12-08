# Offline candidate selection and rollback replay

`select_candidate` searches up to eight explicit retrieval configurations using a pinned public or synthetic development split. A configuration chooses one of two shipped rank orders and a result limit from 1 to 16. The search preserves incomplete receipt status and requires known scores, no per-query regression and a strict aggregate gain. Sorted configuration digests resolve ties deterministically. Unknown development outcomes yield `incomparable`. Known ties and regressions with no acceptable gain yield `no_improvement`.

Each split identity binds its detached query receipts, supplied relevance judgments and split name. The fixed test fixture carries independently supplied digest pins for both splits and the shipped `candidate_acceptance.AcceptancePlan` scoring manifest. The plan binds exact case and query identities, binary or unknown labels and policy. The evaluator verifies all three pins, rejects exact cross-split case and query reuse through the shipped contract and checks for duplicate source digests among returned matches. These checks cover declared identities and returned matches. Production holdout custody and semantic contamination checks require a separate boundary.

The optimizer receives only development data. A separate evaluator capability admits protected data and binds each usage receipt to the paired dataset pins, scoring plan, exact application revision, variant and recomputed outputs. The offline scorer uses integer reciprocal rank for the first relevant document, full credit for known empty results with empty gold, and an unknown result for incomplete receipts or unknown judgments. The shipped comparator enforces label agreement, lifecycle and score and usage limits from the declared plan. The additional held-out gate requires a strict gain on at least one known pair and no held-out regression. The fixture supplies elapsed time, token and cost metadata to exercise these gates. The metadata makes no production measurement or budget-enforcement claim.

The replay application stages one qualified candidate. Its separate operator capability approves an exact qualification identity and current application revision. Promotion and rollback use a lock and compare-and-swap on that revision. Rollback requires the exact promotion receipt, restores the saved prior configuration and advances the revision generation. Tests reapply the restored configuration to both pinned splits and compare output identities with the original incumbent. The in-memory capabilities model distinct trusted callers for this fixture. A production integration needs an authenticated operator, independent evaluator custody and measurements, a durable atomic configuration store and execution evidence for live activation and recovery.

## Executed verification

```text
python -B -m unittest discover -s tests/contracts/investigation -p 'test_candidate_*.py' -v
Ran 15 tests in 0.738s
OK
```

The suite ran both the seven replay tests and the eight shipped acceptance tests. The replay generated real search receipts from synthetic text and exercised successful qualification, operator promotion, output-equivalent rollback, concurrent and stale compare-and-swap refusal, budget excess, missing usage, holdout ties and regression, unknowns, and manifest and receipt substitution. The selection test also blocked search, file and socket access during selection.

A separate local check adapted the previously supplied independent synthetic holdout to the same replay after fixing development and the search space. The evaluator re-executed the public literal search over its six supplied queries. All six had unchanged rankings, with five scored ties and one unknown label. Qualification returned `inconclusive`, and promotion was refused. The supplied holdout is an existing fixture and this replay is a regression check, not a new blind evaluation.

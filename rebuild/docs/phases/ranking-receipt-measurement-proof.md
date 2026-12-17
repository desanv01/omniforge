# E7 ranking receipt replay and measurement

`measure_replay` takes a bounded set of shipped detached query receipts with previously recorded association-order result digests. The caller pins the entire set independently before replay. The harness runs the shipped baseline and reproduces every expected result before running the shipped hit-count comparison. A changed receipt, duplicate receipt ID, wrong baseline result, or over-limit cohort refuses. The limit is 16 queries and 512 supplied ranges in total, with the shipped per-query limits still in effect.

Each row records the original receipt ID, exact baseline and candidate output digests, reported receipt status, range count and both document orders. Both paths receive the same detached metadata. The harness checks that hit-count ranking preserves the admitted query and retrieved membership, and preserves the order of incomplete prefixes. Rankings retain supplied-snapshot coverage and inherit their shipped receipt provenance.

The harness times each actual ranking call with the local monotonic performance counter. It records per-query baseline and candidate durations and their signed difference, counts actual ranking calls, and reports the number of ranges supplied to the candidate. The range count is an input-size measure. A backward timing interval yields an explicit unknown without discarding other samples. The deterministic replay digest excludes timing. A separate timing digest binds the measured samples to the exact replay output. These measurements include the public ranking call's receipt checks and exclude receipt acquisition, outer digest checks and the holdout join. A single batch runs baselines before candidates to check all pins before candidate work. Its durations are local observations and cannot establish systematic speed differences or remote cost.

`evaluate_holdout` accepts only the exact replay and a closed tuple of independently pinned document-label panels keyed by baseline digest. The panel must match the replay's case set exactly. The caller can author and store the panel independently of ranking. This join invokes no ranker. Each explicit positive, negative or unknown label retains its two positions and outcome. For a complete result, an absent association remains a recorded miss when labelled positive. For an incomplete result, positions used for evaluation and the label outcome remain unknown. An absent panel and an explicit empty panel have distinct representations. The per-label comparison treats moving a positive earlier or a negative later as an improvement and carries no aggregate promotion decision.

## Focused evidence

```text
python -B -m unittest tests.contracts.investigation.test_ranking_receipt_measurement -v
Ran 6 tests in 0.072s
OK
```

The timing regression then added an explicit negative-delta assertion and passed its targeted rerun in 0.017s.

The fixture captures four invented queries through shipped literal search and pins their prior baseline outputs, resulting replay and separate holdout panel. The measured batch executes four baseline and four candidate ranking calls over eight ranges. A single observed run took 1.085 ms in the baseline calls and 1.022 ms in the candidate calls combined. The fixture preserves a known positive miss, an explicit unknown label, a capped query, an empty panel and a missing panel. It exercises both improving and regressing label movements. It also verifies the exact candidate output digests, call counts, negative and unknown timing deltas, foreign or altered pins and membership refusal. The measurement test blocks search, file and socket calls after receipt capture. The holdout test blocks the ranker during evaluation.

The fixture uses hand-authored synthetic labels from this work session. It demonstrates the interface for a separately authored panel. No previously held-out content, existing ranker, acceptance policy, or deployment state changed. The rejected first-position candidate remains outside this harness.
